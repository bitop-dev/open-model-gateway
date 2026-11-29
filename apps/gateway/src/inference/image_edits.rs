//! Image edit workload (`POST /v1/images/edits`, #50): one to
//! [`EDIT_MAX_IMAGES`] input images, an optional mask and a prompt in;
//! base64 images out, exactly as image generation (`inference::images`).
//!
//! Input images are raw bytes the frontend has already checked: PNG, JPEG or
//! WebP magic, and a header that states dimensions with no side above
//! [`EDIT_MAX_SIDE`] (an image whose header the gateway cannot read is
//! refused, so these checks cannot be skipped). Their bytes are bounded together by the edits body cap
//! ([`ImageEditLimits`]), the replica's image buffer and the key's share of
//! it (`http::image_edits_body`), not per image: this endpoint takes photos.
//! They are shared slices of the received body, so cloning a request for
//! another attempt, or writing the upstream body, copies no image byte. The
//! mask is a PNG of the first image's dimensions whose colour type can
//! carry alpha (a greyscale or truecolour mask without it is refused). No `Debug` on any type that carries a prompt or an image.
//!
//! Pricing: the workload is `images`, held and settled as generation is.
//! Providers count image input tokens in `input_tokens`, which the price's
//! input rate values; where the provider's image input rate is higher, that
//! is an underestimate until the price states an image input rate.
use async_trait::async_trait;
use axum::body::Bytes;

use super::{
    error::InferenceError,
    image_buffer::{ImageInputLimits, MIB, TEXT_BODY_BYTES},
    images::{IMAGE_MAX_N, IMAGE_MAX_PROMPT_CHARS, ImageQuality, ImageResponse, ImageSize},
    types::{ApiProtocol, Deployment, ImageType, Usage, WorkloadKind},
    workload::{OutputReservation, Workload, WorkloadAdmission},
};
use crate::{billing::MeterUsage, providers::ProviderAdapter};

type Result<T> = std::result::Result<T, InferenceError>;

/// Input images per edit request (OpenAI's GPT image models accept 16).
pub const EDIT_MAX_IMAGES: usize = 16;
/// The largest side, in pixels, of an image whose header states it.
pub const EDIT_MAX_SIDE: u32 = 16_384;

/// One validated input image or mask.
#[derive(Clone)]
pub struct EditImage {
    bytes: Bytes,
    media_type: ImageType,
    dimensions: (u32, u32),
}
impl EditImage {
    /// A PNG, JPEG or WebP image identified by its magic bytes whose header
    /// states its dimensions, no side above [`EDIT_MAX_SIDE`]; `None` for
    /// anything else (GIF included: no edit provider accepts it).
    pub(crate) fn new(bytes: Bytes) -> Option<Self> {
        let (media_type, dimensions) = crate::protocols::image_input::sniff_raw(&bytes)?;
        let (w, h) = dimensions?;
        (media_type != ImageType::Gif && w <= EDIT_MAX_SIDE && h <= EDIT_MAX_SIDE).then_some(Self {
            bytes,
            media_type,
            dimensions: (w, h),
        })
    }
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }
    pub fn media_type(&self) -> ImageType {
        self.media_type
    }
    pub fn dimensions(&self) -> (u32, u32) {
        self.dimensions
    }
    /// Whether a PNG may carry the alpha channel a mask needs, from its
    /// `IHDR` colour type (the byte after the bit depth, offset 25): 4
    /// (greyscale with alpha) and 6 (truecolour with alpha) do; 0
    /// (greyscale) and 2 (truecolour) cannot; 3 (palette) carries its
    /// transparency in a later chunk the header does not show, so it is
    /// left to the provider. `new` has read this header for the dimensions.
    pub(crate) fn may_have_alpha(&self) -> bool {
        self.media_type == ImageType::Png && matches!(self.bytes.get(25), Some(3 | 4 | 6))
    }
}

#[derive(Clone)]
pub struct ImageEditRequest {
    pub model: String,
    pub prompt: String,
    pub images: Vec<EditImage>,
    pub mask: Option<EditImage>,
    pub n: u32,
    pub size: Option<ImageSize>,
    pub quality: Option<ImageQuality>,
    /// Upstream response cap in bytes (server configuration, never client input).
    pub max_response_bytes: usize,
}
impl ImageEditRequest {
    /// Pure bounds. Each refusal that a client can fix names its field.
    pub fn validate(&self) -> Result<()> {
        self.validate_fields()?;
        if self.images.is_empty() || self.images.len() > EDIT_MAX_IMAGES {
            return Err(InferenceError::InvalidField("image"));
        }
        if let Some(mask) = &self.mask {
            let first = self.images[0].dimensions;
            if !mask.may_have_alpha() || mask.dimensions != first {
                return Err(InferenceError::InvalidField("mask"));
            }
        }
        Ok(())
    }
    /// The bounds of everything but the images: what a request whose stored
    /// files are still to be read is checked against first, so a request
    /// refused anyway reads none.
    pub fn validate_fields(&self) -> Result<()> {
        if self.model.trim().is_empty() || self.model.len() > 200 {
            return Err(InferenceError::InvalidField("model"));
        }
        if self.prompt.trim().is_empty() || self.prompt.chars().count() > IMAGE_MAX_PROMPT_CHARS {
            return Err(InferenceError::InvalidField("prompt"));
        }
        if !(1..=IMAGE_MAX_N).contains(&self.n) {
            return Err(InferenceError::InvalidField("n"));
        }
        if self.max_response_bytes < 1024 {
            return Err(InferenceError::InvalidRequest);
        }
        Ok(())
    }
    /// Request-derived meter ceilings, as for generation: `n` images, one
    /// request, zero elsewhere.
    pub fn unit_ceilings(&self) -> MeterUsage {
        MeterUsage {
            output_images: Some(u64::from(self.n)),
            input_characters: Some(0),
            input_audio_seconds_ms: Some(0),
            output_audio_seconds_ms: Some(0),
            search_units: Some(0),
            requests: Some(1),
            output_video_seconds_ms: None,
        }
    }
}

/// `GATEWAY_MAX_BODY_BYTES_IMAGE_EDITS`: the largest edit body, images
/// included. A large body holds its length of the replica's image buffer
/// (one copy: the upstream body is written from its slices), so the cap is
/// at most one key's share of the buffer, or the 2 MiB a body may send
/// without the buffer when the share is smaller: every body under the cap
/// can be admitted, and one over it is refused for good (413), never as
/// busy. Unset, it is 20 MiB or that largest value, whichever is smaller,
/// so a small (or zero) buffer never stops startup; a value set outside the
/// range does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageEditLimits {
    pub body_bytes: usize,
}
impl Default for ImageEditLimits {
    fn default() -> Self {
        Self {
            body_bytes: 20 * MIB,
        }
    }
}
impl ImageEditLimits {
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        image_input: &ImageInputLimits,
    ) -> anyhow::Result<Self> {
        const NAME: &str = "GATEWAY_MAX_BODY_BYTES_IMAGE_EDITS";
        let largest = key_share_bytes(image_input).max(TEXT_BODY_BYTES);
        let body_bytes = match lookup(NAME) {
            None => Self::default().body_bytes.min(largest),
            Some(v) => v
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("{NAME} must be a whole number of bytes"))?,
        };
        anyhow::ensure!(
            (TEXT_BODY_BYTES..=largest).contains(&body_bytes),
            "{NAME} must be between {TEXT_BODY_BYTES} (2 MiB) and {largest} bytes, one key's share \
             of GATEWAY_IMAGE_INPUT_BUFFER_BYTES"
        );
        Ok(Self { body_bytes })
    }
}
/// One key's share of the image buffer in bytes: the buffer's own rule
/// (`ImageInputLimits::key_share_mib`, which `ImageBuffer` enforces).
fn key_share_bytes(limits: &ImageInputLimits) -> usize {
    limits.key_share_mib() * MIB
}

#[async_trait]
impl Workload for ImageEditRequest {
    type Response = ImageResponse;
    const PROTOCOL: ApiProtocol = ApiProtocol::Images;
    // The `images` guardrail workload, whose content is never read: a rule
    // that names it with `uninspectable: deny` refuses every edit before
    // admission.
    const GUARDRAIL: crate::guardrails::policy::Workload =
        crate::guardrails::policy::Workload::Images;
    fn model(&self) -> &str {
        &self.model
    }
    fn validate(&self) -> Result<()> {
        ImageEditRequest::validate(self)
    }
    fn admission(&self) -> WorkloadAdmission {
        WorkloadAdmission {
            kind: WorkloadKind::Images,
            // As for generation: image output tokens cannot be bounded by
            // the request, and the input (text and image tokens) is held at
            // the price's input ceiling.
            output: OutputReservation::PriceCeiling,
            unit_ceilings: self.unit_ceilings(),
            image_input: true,
        }
    }
    fn supported_by(&self, adapter: &dyn ProviderAdapter, target: &Deployment) -> bool {
        adapter.supports_image_edit(target, self)
    }
    async fn dispatch(
        self,
        adapter: &dyn ProviderAdapter,
        target: &Deployment,
    ) -> Result<ImageResponse> {
        adapter.execute_image_edits(target, self).await
    }
    fn usage(response: &ImageResponse) -> Usage {
        response.usage
    }
    fn valid_response(&self, response: &ImageResponse) -> bool {
        response.valid_for_ceilings(self.n, self.unit_ceilings())
    }
}

#[cfg(test)]
pub(crate) mod fixtures {
    use super::super::images::fixtures::{JPEG_1X1, PNG_1X1};
    use axum::body::Bytes;

    fn decode(b64: &str) -> Bytes {
        Bytes::from(super::super::images::decode_base64(b64).expect("fixture"))
    }
    pub fn png() -> Bytes {
        decode(PNG_1X1)
    }
    pub fn jpeg() -> Bytes {
        decode(JPEG_1X1)
    }
    /// A PNG header stating `width`×`height` (enough for the dimension read).
    pub fn png_sized(width: u32, height: u32) -> Bytes {
        png_coloured(width, height, 6)
    }
    /// A PNG header of `width`×`height` and colour type `colour`.
    pub fn png_coloured(width: u32, height: u32, colour: u8) -> Bytes {
        let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, colour, 0, 0, 0]);
        Bytes::from(bytes)
    }
    /// The 1×1 PNG fixture (truecolour) marked truecolour with alpha, a mask
    /// for [`png`]-sized images.
    pub fn mask_png() -> Bytes {
        let mut bytes = png().to_vec();
        bytes[25] = 6;
        Bytes::from(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::{fixtures::*, *};

    fn image(bytes: Bytes) -> EditImage {
        EditImage::new(bytes).expect("valid image")
    }
    fn request() -> ImageEditRequest {
        ImageEditRequest {
            model: "company/image".into(),
            prompt: "add a hat".into(),
            images: vec![image(png())],
            mask: None,
            n: 1,
            size: None,
            quality: None,
            max_response_bytes: 20 * 1024 * 1024,
        }
    }

    #[test]
    fn images_are_png_jpeg_or_webp_within_the_side_limit() {
        assert_eq!(image(png()).media_type(), ImageType::Png);
        assert_eq!(image(png()).dimensions(), (1, 1));
        assert_eq!(image(jpeg()).media_type(), ImageType::Jpeg);
        let webp = Bytes::from(
            super::super::images::decode_base64(super::super::images::fixtures::WEBP_PREFIX)
                .unwrap(),
        );
        assert_eq!(image(webp).media_type(), ImageType::Webp);
        // No per-image byte limit: an image larger than the chat routes'
        // per-image limit is taken (the body cap and the buffer bound it).
        let mut big = png().to_vec();
        big.resize(crate::protocols::image_input::MAX_DECODED_BYTES + 1, 0);
        assert!(EditImage::new(Bytes::from(big)).is_some());
        assert!(EditImage::new(png_sized(EDIT_MAX_SIDE, 1)).is_some());
        for bad in [
            Bytes::new(),
            png_sized(EDIT_MAX_SIDE + 1, 1),
            png_sized(1, EDIT_MAX_SIDE + 1),
            Bytes::from_static(b"GIF89a\x01\0\x01\0"),
            Bytes::from_static(b"<svg xmlns='http://www.w3.org/2000/svg'/>"),
            Bytes::from_static(b"not an image"),
        ] {
            assert!(EditImage::new(bad).is_none());
        }
    }

    #[test]
    fn request_bounds_name_their_field() {
        assert!(request().validate().is_ok());
        let field = |r: ImageEditRequest| r.validate().err();
        let named = |f| Some(InferenceError::InvalidField(f));
        assert_eq!(field(ImageEditRequest { n: 0, ..request() }), named("n"));
        assert_eq!(
            field(ImageEditRequest {
                n: IMAGE_MAX_N + 1,
                ..request()
            }),
            named("n")
        );
        assert_eq!(
            field(ImageEditRequest {
                prompt: " ".into(),
                ..request()
            }),
            named("prompt")
        );
        assert_eq!(
            field(ImageEditRequest {
                prompt: "é".repeat(IMAGE_MAX_PROMPT_CHARS + 1),
                ..request()
            }),
            named("prompt")
        );
        assert_eq!(
            field(ImageEditRequest {
                model: String::new(),
                ..request()
            }),
            named("model")
        );
        assert_eq!(
            field(ImageEditRequest {
                images: vec![],
                ..request()
            }),
            named("image")
        );
        assert_eq!(
            field(ImageEditRequest {
                images: vec![image(png()); EDIT_MAX_IMAGES + 1],
                ..request()
            }),
            named("image")
        );
        assert!(
            ImageEditRequest {
                images: vec![image(png()); EDIT_MAX_IMAGES],
                n: IMAGE_MAX_N,
                ..request()
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn the_mask_is_a_png_of_the_first_images_size() {
        let with_mask = |first: Bytes, mask: Bytes| ImageEditRequest {
            images: vec![image(first), image(jpeg())],
            mask: Some(image(mask)),
            ..request()
        };
        assert!(
            with_mask(png_sized(64, 32), png_sized(64, 32))
                .validate()
                .is_ok()
        );
        // A header that states no dimensions is refused, so neither the
        // side nor the mask check can be skipped.
        for no_size in [
            Bytes::from_static(b"\xff\xd8\xff\xe0 no frame header"),
            Bytes::from_static(b"\x89PNG\r\n\x1a\n"),
        ] {
            assert!(EditImage::new(no_size).is_none());
        }
        // A mask whose colour type cannot carry alpha (greyscale 0,
        // truecolour 2) is refused; with alpha (4, 6) or a palette (3,
        // whose transparency the header does not show) it is taken.
        for (colour, ok) in [(0, false), (2, false), (3, true), (4, true), (6, true)] {
            assert_eq!(
                with_mask(png_sized(64, 32), png_coloured(64, 32, colour))
                    .validate()
                    .is_ok(),
                ok,
                "colour type {colour}"
            );
        }
        assert_eq!(
            with_mask(png(), png()).validate(),
            Err(InferenceError::InvalidField("mask")),
            "the truecolour fixture has no alpha"
        );
        assert!(with_mask(png(), mask_png()).validate().is_ok());
        // The JPEG fixture states 1x1, so a 64x32 mask does not fit it.
        assert_eq!(
            with_mask(jpeg(), png_sized(64, 32)).validate(),
            Err(InferenceError::InvalidField("mask"))
        );
        for (first, mask) in [
            (png_sized(64, 32), png_sized(32, 64)),
            (png_sized(1, 1), jpeg()),
        ] {
            assert_eq!(
                with_mask(first, mask).validate(),
                Err(InferenceError::InvalidField("mask"))
            );
        }
    }

    #[test]
    fn ceilings_match_generation_and_clones_share_bytes() {
        let r = ImageEditRequest {
            n: 3,
            mask: Some(image(png())),
            ..request()
        };
        assert_eq!(
            r.unit_ceilings().counts(),
            [Some(3), Some(0), Some(0), Some(0), Some(0), Some(1), None]
        );
        // A clone shares the image bytes rather than copying them.
        let clone = r.clone();
        assert_eq!(
            clone.images[0].bytes().as_ptr(),
            r.images[0].bytes().as_ptr()
        );
    }

    #[test]
    fn the_body_cap_fits_one_keys_share() {
        let input = ImageInputLimits::default();
        assert_eq!(key_share_bytes(&input), 24 * MIB);
        let read = |v: Option<&str>, input: &ImageInputLimits| {
            ImageEditLimits::from_lookup(|_| v.map(str::to_owned), input)
        };
        assert_eq!(read(None, &input).unwrap().body_bytes, 20 * MIB);
        assert_eq!(read(Some("25165824"), &input).unwrap().body_bytes, 24 * MIB);
        for bad in ["25165825", "2097151", "-1", "lots"] {
            assert!(read(Some(bad), &input).is_err(), "{bad}");
        }
        // A smaller buffer lowers the share, and the default must follow.
        let small = ImageInputLimits {
            buffer_bytes: 32 * MIB,
            ..input
        };
        assert_eq!(key_share_bytes(&small), 20 * MIB);
        assert!(read(None, &small).is_ok());
        // Smaller than the default cap: unset follows the share, set above
        // it stops startup (the Spark demo's 12 MiB buffer, for one).
        let demo = ImageInputLimits {
            buffer_bytes: 12 * MIB,
            ..input
        };
        assert_eq!(read(None, &demo).unwrap().body_bytes, 12 * MIB);
        assert!(read(Some("20971520"), &demo).is_err());
        // No buffer: only bodies a request may send without it.
        for buffer_bytes in [0, MIB] {
            let none = ImageInputLimits {
                buffer_bytes,
                ..input
            };
            assert_eq!(read(None, &none).unwrap().body_bytes, TEXT_BODY_BYTES);
            assert!(read(Some("2097153"), &none).is_err());
        }
    }
}
