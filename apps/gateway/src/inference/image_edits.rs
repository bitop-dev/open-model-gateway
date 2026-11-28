//! Image edit workload (`POST /v1/images/edits`, #50): one to
//! [`EDIT_MAX_IMAGES`] input images, an optional mask and a prompt in;
//! base64 images out, exactly as image generation (`inference::images`).
//!
//! Input images are raw bytes the frontend has already checked (PNG, JPEG or
//! WebP magic, at most `image_input::MAX_DECODED_BYTES` each, the header's
//! dimensions when it states them). They are shared slices of the received
//! body, so cloning a request for another attempt copies no image byte. The
//! mask is a PNG whose dimensions, when both headers state them, equal the
//! first image's. No `Debug` on any type that carries a prompt or an image.
use axum::body::Bytes;

use super::{
    error::InferenceError,
    images::{IMAGE_MAX_N, IMAGE_MAX_PROMPT_CHARS, ImageQuality, ImageSize},
    types::ImageType,
};
use crate::billing::MeterUsage;

type Result<T> = std::result::Result<T, InferenceError>;

/// Input images per edit request (OpenAI's GPT image models accept 16).
pub const EDIT_MAX_IMAGES: usize = 16;

/// One validated input image or mask.
#[derive(Clone)]
pub struct EditImage {
    bytes: Bytes,
    media_type: ImageType,
    dimensions: Option<(u32, u32)>,
}
impl EditImage {
    /// A PNG, JPEG or WebP image within the shared per-image byte limit,
    /// identified by its magic bytes; `None` for anything else (GIF
    /// included: no edit provider accepts it).
    pub(crate) fn new(bytes: Bytes) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > crate::protocols::image_input::MAX_DECODED_BYTES {
            return None;
        }
        let (media_type, dimensions) = crate::protocols::image_input::sniff_raw(&bytes)?;
        (media_type != ImageType::Gif).then_some(Self {
            bytes,
            media_type,
            dimensions,
        })
    }
    pub fn bytes(&self) -> &Bytes {
        &self.bytes
    }
    pub fn media_type(&self) -> ImageType {
        self.media_type
    }
    pub fn dimensions(&self) -> Option<(u32, u32)> {
        self.dimensions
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
        if self.model.trim().is_empty() || self.model.len() > 200 {
            return Err(InferenceError::InvalidField("model"));
        }
        if self.prompt.trim().is_empty() || self.prompt.chars().count() > IMAGE_MAX_PROMPT_CHARS {
            return Err(InferenceError::InvalidField("prompt"));
        }
        if !(1..=IMAGE_MAX_N).contains(&self.n) {
            return Err(InferenceError::InvalidField("n"));
        }
        if self.images.is_empty() || self.images.len() > EDIT_MAX_IMAGES {
            return Err(InferenceError::InvalidField("image"));
        }
        if let Some(mask) = &self.mask {
            let first = self.images[0].dimensions;
            if mask.media_type != ImageType::Png
                || matches!((mask.dimensions, first), (Some(m), Some(f)) if m != f)
            {
                return Err(InferenceError::InvalidField("mask"));
            }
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
    /// Bytes of input image data the request carries (images and mask).
    pub fn image_bytes(&self) -> usize {
        self.images
            .iter()
            .chain(&self.mask)
            .map(|i| i.bytes.len())
            .sum()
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
        let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".to_vec();
        bytes.extend_from_slice(&width.to_be_bytes());
        bytes.extend_from_slice(&height.to_be_bytes());
        bytes.extend_from_slice(&[8, 6, 0, 0, 0]);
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
    fn images_are_png_jpeg_or_webp_within_the_shared_limit() {
        assert_eq!(image(png()).media_type(), ImageType::Png);
        assert_eq!(image(png()).dimensions(), Some((1, 1)));
        assert_eq!(image(jpeg()).media_type(), ImageType::Jpeg);
        let webp = Bytes::from(
            super::super::images::decode_base64(super::super::images::fixtures::WEBP_PREFIX)
                .unwrap(),
        );
        assert_eq!(image(webp).media_type(), ImageType::Webp);
        let limit = crate::protocols::image_input::MAX_DECODED_BYTES;
        let mut big = png().to_vec();
        big.resize(limit, 0);
        assert!(EditImage::new(Bytes::from(big.clone())).is_some());
        big.push(0);
        for bad in [
            Bytes::new(),
            Bytes::from(big),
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
        // An unstated dimension leaves the check to the provider.
        let unsized_jpeg = Bytes::from_static(b"\xff\xd8\xff\xe0 no frame header");
        assert_eq!(image(unsized_jpeg.clone()).dimensions(), None);
        assert!(
            with_mask(unsized_jpeg, png_sized(64, 32))
                .validate()
                .is_ok()
        );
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
    fn ceilings_match_generation_and_bytes_are_counted() {
        let r = ImageEditRequest {
            n: 3,
            mask: Some(image(png())),
            ..request()
        };
        assert_eq!(
            r.unit_ceilings().counts(),
            [Some(3), Some(0), Some(0), Some(0), Some(0), Some(1), None]
        );
        assert_eq!(r.image_bytes(), 2 * png().len());
        // A clone shares the image bytes rather than copying them.
        let clone = r.clone();
        assert_eq!(
            clone.images[0].bytes().as_ptr(),
            r.images[0].bytes().as_ptr()
        );
    }
}
