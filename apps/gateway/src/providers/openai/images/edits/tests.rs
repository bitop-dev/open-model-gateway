use super::*;
use crate::{
    inference::{
        image_edits::fixtures::{jpeg, mask_png, png},
        images::{ImageQuality, ImageSize, fixtures::*},
    },
    protocols::audio::multipart,
    providers::{
        ProviderAdapter,
        images::mock::Mock,
        secrets::{Secret, SecretResolver},
    },
};
use serde_json::{Value, json};
use std::sync::Arc;

struct Resolver;
impl SecretResolver for Resolver {
    fn resolve(&self, reference: &str) -> Result<Secret> {
        assert_eq!(reference, "test-key-reference");
        Secret::new("local-mock-key".into())
    }
}
fn adapter(mock: &Mock) -> OpenAiAdapter {
    OpenAiAdapter::for_test(Arc::new(Resolver), mock.base.clone())
}
fn target() -> Deployment {
    Deployment {
        image_input: false,
        document_input: false,
        id: uuid::Uuid::new_v4(),
        provider: "openai".into(),
        upstream_model: "gpt-image-1.5".into(),
        credential_ref: "test-key-reference".into(),
        endpoint: None,
        region: None,
        supported_protocols: vec!["images".into()],
    }
}
fn request(n: u32) -> ImageEditRequest {
    ImageEditRequest {
        model: "company/image".into(),
        prompt: "add a hat".into(),
        images: vec![
            EditImage::new(png()).unwrap(),
            EditImage::new(jpeg()).unwrap(),
        ],
        mask: Some(EditImage::new(mask_png()).unwrap()),
        n,
        size: Some(ImageSize::Pixels {
            width: 1024,
            height: 1536,
        }),
        quality: Some(ImageQuality::High),
        max_response_bytes: 20 * 1024 * 1024,
    }
}
/// The documented edit response: generation's shape, with image input
/// tokens in `input_tokens_details`.
fn body(images: &[&str]) -> Value {
    json!({
        "created": 1791432289, "background": "opaque", "output_format": "png",
        "quality": "high", "size": "1024x1536",
        "data": images.iter().map(|b| json!({"b64_json": b})).collect::<Vec<_>>(),
        "usage": {"input_tokens": 1_300, "input_tokens_details": {"image_tokens": 1_291, "text_tokens": 9},
                  "output_tokens": 6_240, "total_tokens": 7_540}
    })
}

#[tokio::test]
async fn the_upstream_form_is_the_gateways_own_and_carries_the_images_unchanged() {
    let mock = Mock::json("/v1", body(&[PNG_1X1, PNG_1X1])).await;
    let response = adapter(&mock)
        .execute_image_edits(&target(), request(2))
        .await
        .unwrap();
    let (headers, path, raw) = mock.last_raw();
    assert_eq!(path, "/v1/images/edits");
    assert_eq!(headers["authorization"], "Bearer local-mock-key");
    assert_eq!(
        headers["content-length"].to_str().unwrap(),
        raw.len().to_string()
    );
    let content_type = headers["content-type"].to_str().unwrap();
    let boundary = multipart::boundary(content_type).unwrap();
    let parts = multipart::parse(&raw, &boundary, 32).unwrap();
    let summary: Vec<(&str, Option<&str>, Option<&str>)> = parts
        .iter()
        .map(|p| {
            (
                p.name.as_str(),
                p.filename.as_deref(),
                p.content_type.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("model", None, None),
            ("prompt", None, None),
            ("n", None, None),
            ("size", None, None),
            ("quality", None, None),
            ("image[]", Some("image-1.png"), Some("image/png")),
            ("image[]", Some("image-2.jpg"), Some("image/jpeg")),
            ("mask", Some("mask.png"), Some("image/png")),
        ]
    );
    let text = |i: usize| std::str::from_utf8(parts[i].data).unwrap();
    assert_eq!(
        (text(0), text(1), text(2), text(3), text(4)),
        ("gpt-image-1.5", "add a hat", "2", "1024x1536", "high")
    );
    assert_eq!(parts[5].data, &png()[..]);
    assert_eq!(parts[6].data, &jpeg()[..]);
    assert_eq!(parts[7].data, &mask_png()[..]);

    assert_eq!(response.images.len(), 2);
    // Image input tokens are inside `input_tokens`, charged at its rate.
    assert_eq!(response.usage.input_tokens, Some(1_300));
    assert_eq!(response.usage.output_tokens, Some(6_240));
    let meters = response.usage.meters.unwrap();
    assert_eq!((meters.output_images, meters.requests), (Some(2), Some(1)));
    assert_eq!(
        response
            .usage
            .output_image_variant
            .as_ref()
            .map(|v| v.as_str()),
        Some("1024x1536")
    );
    assert!(response.valid_for_ceilings(2, request(2).unit_ceilings()));
}

#[tokio::test]
async fn optional_fields_are_left_out_and_a_single_image_still_uses_the_array_name() {
    let mock = Mock::json("/v1", body(&[PNG_1X1])).await;
    let r = ImageEditRequest {
        images: vec![EditImage::new(png()).unwrap()],
        mask: None,
        size: None,
        quality: None,
        ..request(1)
    };
    adapter(&mock)
        .execute_image_edits(&target(), r)
        .await
        .unwrap();
    let (headers, _, raw) = mock.last_raw();
    let boundary = multipart::boundary(headers["content-type"].to_str().unwrap()).unwrap();
    let names: Vec<String> = multipart::parse(&raw, &boundary, 32)
        .unwrap()
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert_eq!(names, ["model", "prompt", "n", "image[]"]);
}

#[tokio::test]
async fn support_and_origin_are_checked_before_any_request() {
    let mock = Mock::json("/v1", body(&[PNG_1X1])).await;
    let a = adapter(&mock);
    assert!(a.supports_image_edit(&target(), &request(1)));
    let dall_e = Deployment {
        upstream_model: "dall-e-3".into(),
        ..target()
    };
    assert!(!a.supports_image_edit(&dall_e, &request(1)));
    let tier = ImageEditRequest {
        size: Some(ImageSize::parse("1K").unwrap()),
        ..request(1)
    };
    assert!(!a.supports_image_edit(&target(), &tier));
    let odd = ImageEditRequest {
        size: Some(ImageSize::parse("512x512").unwrap()),
        ..request(1)
    };
    assert!(!a.supports_image_edit(&target(), &odd));
    assert_eq!(
        a.execute_image_edits(&dall_e, request(1)).await.err(),
        Some(InferenceError::Unsupported)
    );
    for bad in [
        Deployment {
            endpoint: Some("https://elsewhere.example/v1".into()),
            ..target()
        },
        Deployment {
            credential_ref: "none".into(),
            ..target()
        },
        Deployment {
            provider: "openrouter".into(),
            ..target()
        },
    ] {
        assert_eq!(
            a.execute_image_edits(&bad, request(1)).await.err(),
            Some(InferenceError::Configuration)
        );
    }
    assert_eq!(mock.count(), 0);
}

#[tokio::test]
async fn invalid_bodies_fail_and_keep_usage_evidence() {
    // One image for two requested: the attempt fails, the usage survives.
    let mock = Mock::json("/v1", body(&[PNG_1X1])).await;
    let (result, evidence) = crate::inference::evidence::capture(
        adapter(&mock).execute_image_edits(&target(), request(2)),
    )
    .await;
    assert_eq!(result.err(), Some(InferenceError::InvalidUpstream));
    assert_eq!(evidence.and_then(|u| u.input_tokens), Some(1_300));
    // A provider error status is classified, its body never read.
    let mock = Mock::serve("/v1", 400, br#"{"error":{"message":"secret"}}"#.to_vec()).await;
    assert!(
        adapter(&mock)
            .execute_image_edits(&target(), request(1))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn dropping_the_call_drops_the_upstream_connection() {
    let dropped = Arc::new(tokio::sync::Notify::new());
    let mock = Mock::pending("/v1", dropped.clone()).await;
    let a = adapter(&mock);
    let target = target();
    let call = a.execute_image_edits(&target, request(1));
    let _ = tokio::time::timeout(std::time::Duration::from_millis(300), call).await;
    tokio::time::timeout(std::time::Duration::from_secs(5), dropped.notified())
        .await
        .expect("the upstream connection is dropped with the call");
}
