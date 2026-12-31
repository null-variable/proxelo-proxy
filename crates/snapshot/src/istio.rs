//! Istio's standard metrics, as a mesh waypoint reports them.

use proxelo_api::snapshot::v1 as ir;

use crate::template::Template;

/// What a site or a stream route adds to Istio's standard metrics.
#[derive(Debug)]
pub struct IstioMetrics {
    pub service: Box<str>,
    pub service_name: Box<str>,
    pub service_namespace: Box<str>,
    pub overrides: Box<[IstioMetricOverride]>,
}

#[derive(Debug)]
pub struct IstioMetricOverride {
    /// Name without the prefix `istio_`. Empty: every metric.
    pub metric: Box<str>,
    pub drop: bool,
    pub labels: Box<[(Box<str>, Template)]>,
    pub removed: Box<[Box<str>]>,
}

/// Whether `s` can be the name of a Prometheus label.
fn label_name(s: &str) -> bool {
    !s.starts_with("__")
        && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
}

/// Builds `m`; an error names the field below it.
pub(crate) fn build(
    m: &ir::IstioMetrics,
    names: &[Box<str>],
) -> Result<IstioMetrics, (String, String)> {
    let mut overrides = Vec::with_capacity(m.overrides.len());
    for (i, o) in m.overrides.iter().enumerate() {
        let mut labels = Vec::with_capacity(o.labels.len());
        for (j, l) in o.labels.iter().enumerate() {
            let at = format!("overrides[{i}].labels[{j}]");
            if !label_name(&l.name) {
                return Err((format!("{at}.name"), "not a label name".into()));
            }
            let value =
                Template::parse_in(&l.value, names).map_err(|e| (format!("{at}.value"), e))?;
            labels.push((l.name.as_str().into(), value));
        }
        overrides.push(IstioMetricOverride {
            metric: o.metric.as_str().into(),
            drop: o.drop,
            labels: labels.into(),
            removed: o.removed_labels.iter().map(|l| l.as_str().into()).collect(),
        });
    }
    Ok(IstioMetrics {
        service: m.service.as_str().into(),
        service_name: m.service_name.as_str().into(),
        service_namespace: m.service_namespace.as_str().into(),
        overrides: overrides.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(name: &str, value: &str) -> Result<IstioMetrics, (String, String)> {
        let m = ir::IstioMetrics {
            service: "web.shop.svc.cluster.local".into(),
            overrides: vec![ir::IstioMetricOverride {
                metric: "requests_total".into(),
                labels: vec![ir::IstioMetricLabel {
                    name: name.into(),
                    value: value.into(),
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        build(&m, &[])
    }

    #[test]
    fn refuses_what_would_break_the_exposition_format() {
        assert!(with("custom_dimension", "$host").is_ok());
        for bad in ["", "9a", "a-b", "a\"", "__name__"] {
            assert_eq!(
                with(bad, "x").unwrap_err().0,
                "overrides[0].labels[0].name",
                "{bad}"
            );
        }
        assert_eq!(
            with("a", "$no_such").unwrap_err().0,
            "overrides[0].labels[0].value"
        );
    }
}
