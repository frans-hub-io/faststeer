//! Ends the running sessions of a person whose user name passes to somebody else
//! (`faststeer release-user`).

use faststeer_core::labels::{annotation, session_selector};
use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, DeleteParams, ListParams, Preconditions};

/// Deletes the session pods of `instance` in `namespace` that belong to the person `name` or to
/// one of the other owner subjects; returns how many.
pub async fn end_sessions_of(
    client: kube::Client,
    namespace: &str,
    instance: &str,
    name: &str,
    subjects: &[String],
) -> anyhow::Result<u64> {
    let pods: Api<Pod> = Api::namespaced(client, namespace);
    let list = pods
        .list(&ListParams::default().labels(&session_selector(instance)))
        .await?;
    let mut n = 0;
    for p in list.items.iter().filter(|p| is_of(p, name, subjects)) {
        let dp = DeleteParams {
            preconditions: p.metadata.uid.clone().map(|uid| Preconditions {
                uid: Some(uid),
                resource_version: None,
            }),
            ..DeleteParams::default()
        };
        match pods
            .delete(p.metadata.name.as_deref().unwrap_or_default(), &dp)
            .await
        {
            Ok(_) => n += 1,
            Err(kube::Error::Api(e)) if matches!(e.code, 404 | 409) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(n)
}

fn is_of(pod: &Pod, name: &str, subjects: &[String]) -> bool {
    let get = |k: &str| pod.metadata.annotations.as_ref()?.get(k);
    match get(annotation::OWNER_SUBJECT) {
        Some(s) => *s == format!("user:{name}") || subjects.contains(s),
        // Sessions of releases that stored no subject.
        None => {
            get(annotation::OWNER_KIND).is_some_and(|k| k == "user")
                && get(annotation::OWNER).is_some_and(|o| o == name)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod(a: &[(&str, &str)]) -> Pod {
        let mut p = Pod::default();
        p.metadata.annotations = Some(
            a.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        );
        p
    }

    #[test]
    fn sessions_of_the_person_and_its_tokens() {
        let of = |a: &[(&str, &str)]| is_of(&pod(a), "ci", &["apiToken:1".into()]);
        assert!(of(&[(annotation::OWNER_SUBJECT, "user:ci")]));
        assert!(of(&[(annotation::OWNER_SUBJECT, "apiToken:1")]));
        assert!(!of(&[(annotation::OWNER_SUBJECT, "apiToken:2")]));
        assert!(!of(&[
            (annotation::OWNER, "ci"),
            (annotation::OWNER_KIND, "user"),
            (annotation::OWNER_SUBJECT, "token:ci")
        ]));
        assert!(of(&[
            (annotation::OWNER, "ci"),
            (annotation::OWNER_KIND, "user")
        ]));
        assert!(!of(&[
            (annotation::OWNER, "ci"),
            (annotation::OWNER_KIND, "token")
        ]));
        assert!(!of(&[]));
    }
}
