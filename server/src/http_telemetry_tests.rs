use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use opentelemetry::trace::TracerProvider;
use opentelemetry_sdk::metrics::data::{AggregatedMetrics, MetricData};
use opentelemetry_sdk::metrics::{InMemoryMetricExporter, SdkMeterProvider};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider};
use tower::ServiceExt;
use tracing_subscriber::prelude::*;

#[test]
fn bounds_http_span_names_and_metric_dimensions() {
    const CHILD: &str = "ATTIC_HTTP_TELEMETRY_TEST_PROCESS";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "http_telemetry_tests::bounds_http_span_names_and_metric_dimensions",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "telemetry subprocess failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "unexpected telemetry diagnostics: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let spans = InMemorySpanExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
        .with_simple_exporter(spans.clone())
        .build();
    let subscriber = tracing_subscriber::registry()
        .with(tracing_opentelemetry::layer().with_tracer(tracer_provider.tracer("http-test")));
    let _guard = tracing::subscriber::set_default(subscriber);
    let metrics = InMemoryMetricExporter::default();
    let meter_provider = SdkMeterProvider::builder()
        .with_periodic_exporter(metrics.clone())
        .build();
    opentelemetry::global::set_meter_provider(meter_provider.clone());

    // Use the application's routes and telemetry. Missing state deliberately stops
    // handlers at extraction, without database or storage dependencies.
    let router = super::http_telemetry(super::api::get_router().fallback(super::fallback));
    let cases = [
        (
            "GET",
            "/cache/0090akqibzaraipyhg7iivfp3vn3s7jl.narinfo",
            "/{cache}/{path}",
        ),
        (
            "GET",
            "/other/00bihryvkr02rbnvk5yfn02rx4h42lwd.narinfo?secret=value",
            "/{cache}/{path}",
        ),
        (
            "GET",
            "/cache/nar/0090akqibzaraipyhg7iivfp3vn3s7jl.nar",
            "/{cache}/nar/{path}",
        ),
        (
            "GET",
            "/other/nar/00bihryvkr02rbnvk5yfn02rx4h42lwd.nar",
            "/{cache}/nar/{path}",
        ),
        ("GET", "/cache/nix-cache-info", "/{cache}/nix-cache-info"),
        ("GET", "/other/nix-cache-info", "/{cache}/nix-cache-info"),
        (
            "GET",
            "/cache/attic-cache-info",
            "/{cache}/attic-cache-info",
        ),
        (
            "GET",
            "/other/attic-cache-info",
            "/{cache}/attic-cache-info",
        ),
        (
            "GET",
            "/_api/v1/cache-config/cache",
            "/_api/v1/cache-config/{cache}",
        ),
        (
            "GET",
            "/_api/v1/cache-config/other",
            "/_api/v1/cache-config/{cache}",
        ),
        (
            "POST",
            "/_api/v1/cache-config/cache",
            "/_api/v1/cache-config/{cache}",
        ),
        (
            "PATCH",
            "/_api/v1/cache-config/cache",
            "/_api/v1/cache-config/{cache}",
        ),
        (
            "DELETE",
            "/_api/v1/cache-config/cache",
            "/_api/v1/cache-config/{cache}",
        ),
        ("HEAD", "/cache/hash.narinfo", "/{cache}/{path}"),
        ("POST", "/cache/hash.narinfo", "/{cache}/{path}"),
        ("GET", "/arbitrary/deep/missing/one", "unmatched"),
        (
            "GET",
            "/arbitrary/deep/missing/two?secret=value",
            "unmatched",
        ),
        ("POST", "/arbitrary/deep/missing/three", "unmatched"),
        ("CUSTOM-ONE", "/arbitrary/deep/missing/four", "unmatched"),
        ("CUSTOM-TWO", "/arbitrary/deep/missing/five", "unmatched"),
        ("GET", "/", "/"),
        (
            "POST",
            "/_api/v1/get-missing-paths",
            "/_api/v1/get-missing-paths",
        ),
        ("PUT", "/_api/v1/upload-path", "/_api/v1/upload-path"),
        ("GET", "/_api/v1/cache-config", "/_api/v1/cache-config"),
    ];
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        for (method, uri, route) in cases {
            let response = router
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::from_bytes(method.as_bytes()).unwrap())
                        .uri(uri)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            if route == "unmatched" {
                assert_eq!(response.status(), StatusCode::NOT_FOUND);
            }
            // Drop response bodies so the TraceLayer's span can close/export.
            drop(response);
        }
    });
    tracer_provider.force_flush().unwrap();
    let exported = spans.get_finished_spans().unwrap();
    let requests: Vec<_> = exported
        .iter()
        .filter(|s| s.attributes.iter().any(|a| a.key.as_str() == "url.path"))
        .collect();
    assert_eq!(requests.len(), cases.len());
    for (span, (method, uri, route)) in requests.iter().zip(cases) {
        let method = if method.starts_with("CUSTOM-") {
            "_OTHER"
        } else {
            method
        };
        assert_eq!(span.name, format!("{method} {route}"));
        let attribute = |key: &str| {
            span.attributes
                .iter()
                .find(|a| a.key.as_str() == key)
                .map(|a| a.value.to_string())
        };
        assert_eq!(attribute("http.route").as_deref(), Some(route));
        assert_eq!(attribute("http.request.method").as_deref(), Some(method));
        assert_eq!(
            attribute("url.path").as_deref(),
            Some(uri.split('?').next().unwrap())
        );
        assert!(attribute("http.response.status_code").is_some());
    }
    meter_provider.force_flush().unwrap();
    let batches = metrics.get_finished_metrics().unwrap();
    let mut instruments = std::collections::HashSet::new();
    for metric in batches
        .iter()
        .flat_map(|b| b.scope_metrics())
        .flat_map(|s| s.metrics())
    {
        let attributes: Vec<Vec<_>> = match metric.data() {
            AggregatedMetrics::U64(MetricData::Sum(sum)) => sum
                .data_points()
                .map(|p| p.attributes().collect())
                .collect(),
            AggregatedMetrics::I64(MetricData::Sum(sum)) => sum
                .data_points()
                .map(|p| p.attributes().collect())
                .collect(),
            AggregatedMetrics::F64(MetricData::Histogram(histogram)) => histogram
                .data_points()
                .map(|p| p.attributes().collect())
                .collect(),
            _ => panic!("unexpected HTTP metric type"),
        };
        instruments.insert(metric.name().to_owned());
        for point in attributes {
            for attribute in point {
                match attribute.key.as_str() {
                    "http.request.method" => assert!(
                        ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "_OTHER"]
                            .contains(&attribute.value.as_str().as_ref())
                    ),
                    "http.route" => assert!(
                        cases
                            .iter()
                            .any(|(_, _, route)| *route == attribute.value.as_str())
                    ),
                    "http.response.status_code" | "http.response.status_class" => {}
                    key => panic!("unexpected HTTP metric dimension: {key}"),
                }
            }
        }
    }
    assert_eq!(
        instruments,
        [
            "http.server.request.count",
            "http.server.active_requests",
            "http.server.request.duration"
        ]
        .map(str::to_owned)
        .into()
    );
    tracer_provider.shutdown().unwrap();
    meter_provider.shutdown().unwrap();
}
