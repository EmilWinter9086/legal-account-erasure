use std::env;
use std::fmt;

pub const SESSION_LIST_PATH: &str = "/v1/auth/session/list_for_user/{user_id}";
pub const SESSION_REVOKE_PATH: &str = "/v1/auth/session/revoke/{session_id}";
pub const KEY_REVOKE_PATH: &str = "/v1/account/keys/revoke/{id}";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InfraiError {
    MissingKey,
    Transport(String),
    Api {
        code: String,
        message: String,
        status: u16,
    },
}

impl fmt::Display for InfraiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingKey => write!(f, "INFRAI_API_KEY is required"),
            Self::Transport(message) => write!(f, "transport error: {message}"),
            Self::Api {
                code,
                message,
                status,
            } => write!(f, "Infrai {status} {code}: {message}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatterIntake {
    pub matter_id: String,
    pub client_email: String,
    pub deadline: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedDocumentDelivery {
    pub document_id: String,
    pub recipient: String,
    pub signed_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionReceipt {
    pub user_id: String,
    pub revoked_sessions: usize,
    pub revoked_key: String,
    pub follow_up: String,
}

pub struct InfraiClient {
    pub base_url: String,
    api_key: String,
    http: reqwest::Client,
}

impl InfraiClient {
    pub fn from_env() -> Result<Self, InfraiError> {
        let api_key = env::var("INFRAI_API_KEY").map_err(|_| InfraiError::MissingKey)?;
        Ok(Self {
            base_url: "https://api.infrai.cc/v1".into(),
            api_key,
            http: reqwest::Client::new(),
        })
    }

    pub async fn revoke_account(
        &self,
        user_id: &str,
        key_id: &str,
    ) -> Result<DeletionReceipt, InfraiError> {
        if self.api_key.is_empty() {
            return Err(InfraiError::MissingKey);
        }
        let sessions = self.list_sessions(user_id).await?;
        for session_id in &sessions {
            self.revoke_session(session_id).await?;
        }
        self.revoke_key(key_id).await?;
        Ok(DeletionReceipt {
            user_id: user_id.into(),
            revoked_sessions: sessions.len(),
            revoked_key: key_id.into(),
            follow_up: "send deadline follow-up to the matter owner".into(),
        })
    }

    fn endpoint(
        &self,
        path: &str,
        placeholder: &str,
        id: &str,
    ) -> Result<reqwest::Url, InfraiError> {
        let prefix = path.split(placeholder).next().unwrap();
        let mut url = reqwest::Url::parse(&format!(
            "{}{}",
            self.base_url.trim_end_matches('/'),
            prefix.trim_start_matches("/v1")
        ))
        .map_err(|error| InfraiError::Transport(error.to_string()))?;
        url.path_segments_mut()
            .map_err(|_| InfraiError::Transport("invalid base URL".into()))?
            .pop_if_empty()
            .push(id);
        Ok(url)
    }

    async fn request(
        &self,
        method: reqwest::Method,
        url: reqwest::Url,
        body: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, InfraiError> {
        let mut request = self
            .http
            .request(method, url)
            .bearer_auth(&self.api_key)
            .timeout(std::time::Duration::from_secs(30));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|error| InfraiError::Transport(error.to_string()))?;
        let status = response.status();
        let envelope: serde_json::Value = response
            .json()
            .await
            .map_err(|error| InfraiError::Transport(error.to_string()))?;
        if !status.is_success() || envelope.get("ok").and_then(|v| v.as_bool()) != Some(true) {
            return Err(InfraiError::Api {
                code: envelope["error"]["code"]
                    .as_str()
                    .unwrap_or("INVALID_RESPONSE")
                    .into(),
                message: envelope["error"]["message"]
                    .as_str()
                    .unwrap_or("request failed")
                    .into(),
                status: status.as_u16(),
            });
        }
        envelope
            .get("data")
            .cloned()
            .ok_or_else(|| InfraiError::Transport("missing response data".into()))
    }

    async fn list_sessions(&self, user_id: &str) -> Result<Vec<String>, InfraiError> {
        let url = self.endpoint(SESSION_LIST_PATH, "{user_id}", user_id)?;
        let data = self.request(reqwest::Method::GET, url, None).await?;
        let sessions = data
            .get("items")
            .or_else(|| data.get("sessions"))
            .and_then(|value| value.as_array())
            .ok_or_else(|| InfraiError::Transport("missing sessions array".into()))?;
        sessions
            .iter()
            .map(|session| {
                session["session_id"]
                    .as_str()
                    .map(String::from)
                    .ok_or_else(|| InfraiError::Transport("missing session_id".into()))
            })
            .collect()
    }

    async fn revoke_session(&self, session_id: &str) -> Result<(), InfraiError> {
        let url = self.endpoint(SESSION_REVOKE_PATH, "{session_id}", session_id)?;
        let data = self
            .request(
                reqwest::Method::POST,
                url,
                Some(serde_json::json!({
                    "session_id": session_id,
                    "idempotency_key": uuid::Uuid::new_v4().to_string()
                })),
            )
            .await?;
        if data["ok"].as_bool() != Some(true) {
            return Err(InfraiError::Transport(
                "session revocation was not confirmed".into(),
            ));
        }
        Ok(())
    }

    async fn revoke_key(&self, key_id: &str) -> Result<(), InfraiError> {
        let url = self.endpoint(KEY_REVOKE_PATH, "{id}", key_id)?;
        let data = self.request(reqwest::Method::DELETE, url, None).await?;
        if data["revoked"].as_bool() != Some(true) {
            return Err(InfraiError::Transport(
                "key revocation was not confirmed".into(),
            ));
        }
        Ok(())
    }
}

pub fn should_delete_account(consent_for_erasure: bool, matter: &MatterIntake) -> bool {
    consent_for_erasure && !matter.matter_id.is_empty() && !matter.client_email.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_revokes_real_ids_and_rejects_failure() {
        use std::io::{Read, Write};
        for reject in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let base_url = format!("http://{}/v1", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                let replies = if reject {
                    vec![(
                        "GET /v1/auth/session/list_for_user/user-test",
                        r#"{"ok":false,"error":{"code":"DENIED","message":"denied"}}"#,
                    )]
                } else {
                    vec![
                        (
                            "GET /v1/auth/session/list_for_user/user-test",
                            r#"{"ok":true,"data":{"items":[{"session_id":"session-test"}]}}"#,
                        ),
                        (
                            "POST /v1/auth/session/revoke/session-test",
                            r#"{"ok":true,"data":{"ok":true}}"#,
                        ),
                        (
                            "DELETE /v1/account/keys/revoke/key-test",
                            r#"{"ok":true,"data":{"revoked":true}}"#,
                        ),
                    ]
                };
                for (expected, body) in replies {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                        .unwrap();
                    let mut bytes = Vec::new();
                    let mut buffer = [0; 4096];
                    loop {
                        let count = stream.read(&mut buffer).unwrap();
                        assert!(count > 0);
                        bytes.extend_from_slice(&buffer[..count]);
                        if let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&bytes[..end]);
                            let length: usize = headers
                                .lines()
                                .find_map(|line| {
                                    line.to_ascii_lowercase()
                                        .strip_prefix("content-length: ")
                                        .map(|v| v.parse().unwrap())
                                })
                                .unwrap_or(0);
                            if bytes.len() >= end + 4 + length {
                                break;
                            }
                        }
                    }
                    let request = String::from_utf8(bytes).unwrap();
                    assert!(request.starts_with(expected));
                    if expected.starts_with("POST") {
                        let body: serde_json::Value =
                            serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap())
                                .unwrap();
                        assert_eq!(body["session_id"], "session-test");
                        assert!(body["idempotency_key"].is_string());
                        assert_eq!(body.as_object().unwrap().len(), 2);
                    }
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).unwrap();
                }
            });
            let client = InfraiClient {
                base_url,
                api_key: "test".into(),
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
            };
            let result = tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(client.revoke_account("user-test", "key-test"));
            if reject {
                assert!(result.is_err());
            } else {
                let receipt = result.unwrap();
                assert_eq!(receipt.revoked_sessions, 1);
                assert_eq!(receipt.revoked_key, "key-test");
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn deletion_requires_erasure_consent_and_identifiable_matter() {
        let matter = MatterIntake {
            matter_id: "M-104".into(),
            client_email: "client@example.test".into(),
            deadline: "2026-11-01".into(),
        };
        assert!(should_delete_account(true, &matter));
        assert!(!should_delete_account(false, &matter));
    }
}
