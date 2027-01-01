//! The request side of the Azure Instance Metadata Service token endpoint.
//! <https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/how-to-use-vm-token>

use serde_json::json;

pub const TOKEN_PATH: &str = "/metadata/identity/oauth2/token";

/// An HTTP status with its JSON body.
#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    pub status: u16,
    pub body: String,
}

impl Answer {
    pub fn error(status: u16, error: &str, description: &str) -> Self {
        Self { status, body: json!({ "error": error, "error_description": description }).to_string() }
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TokenRequest {
    pub resource: String,
    pub client_id: Option<String>,
    pub object_id: Option<String>,
    pub msi_res_id: Option<String>,
}

/// Checks a request the way IMDS does.
pub fn parse(method: &str, path: &str, query: &str, metadata: &str, forwarded: bool) -> Result<TokenRequest, Answer> {
    if path.trim_end_matches('/') != TOKEN_PATH {
        return Err(Answer::error(404, "not_found", "Only the managed identity token endpoint is available"));
    }
    if method != "GET" {
        return Err(Answer::error(405, "invalid_request", "Use GET"));
    }
    if !metadata.eq_ignore_ascii_case("true") {
        return Err(Answer::error(400, "bad_request_102", "Required metadata header not specified"));
    }
    if forwarded {
        return Err(Answer::error(400, "invalid_request", "Requests with X-Forwarded-For are rejected"));
    }
    let url = reqwest::Url::parse(&format!("http://imds/?{query}")).map_err(|_| Answer::error(400, "invalid_request", "Invalid query string"))?;
    let mut request = TokenRequest::default();
    let mut api_version = false;
    for (key, value) in url.query_pairs() {
        let value = value.into_owned();
        match key.as_ref() {
            "api-version" => api_version = !value.is_empty(),
            "resource" => request.resource = value,
            "client_id" => request.client_id = Some(value),
            "object_id" | "principal_id" => request.object_id = Some(value),
            "msi_res_id" | "mi_res_id" => request.msi_res_id = Some(value),
            _ => {}
        }
    }
    if !api_version {
        return Err(Answer::error(400, "invalid_request", "Required api-version parameter not specified"));
    }
    if request.resource.is_empty() {
        return Err(Answer::error(400, "invalid_resource", "Required resource parameter not specified"));
    }
    Ok(request)
}

/// A token as IMDS returns it. The numbers are strings there.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Token {
    pub access_token: String,
    pub client_id: String,
    pub expires_on: i64,
}

pub fn success(token: &Token, resource: &str, now: i64) -> Answer {
    let expires_in = (token.expires_on - now).max(0).to_string();
    let body = json!({
        "access_token": token.access_token,
        "client_id": token.client_id,
        "expires_in": expires_in,
        "expires_on": token.expires_on.to_string(),
        "ext_expires_in": expires_in,
        "not_before": now.to_string(),
        "refresh_token": "",
        "resource": resource,
        "token_type": "Bearer",
    });
    Answer { status: 200, body: body.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const QUERY: &str = "api-version=2018-02-01&resource=https%3A%2F%2Fvault.azure.net";

    #[test]
    fn accepts_the_documented_request() {
        let r = parse("GET", TOKEN_PATH, QUERY, "true", false).unwrap();
        assert_eq!(r.resource, "https://vault.azure.net");
        assert_eq!(r.client_id, None);
    }

    #[test]
    fn rejects_what_imds_rejects() {
        let status = |r: Result<TokenRequest, Answer>| r.unwrap_err();
        assert!(status(parse("GET", TOKEN_PATH, QUERY, "", false)).body.contains("bad_request_102"));
        assert_eq!(status(parse("GET", TOKEN_PATH, QUERY, "true", true)).status, 400);
        assert_eq!(status(parse("POST", TOKEN_PATH, QUERY, "true", false)).status, 405);
        assert_eq!(status(parse("GET", "/metadata/instance", QUERY, "true", false)).status, 404);
        assert!(status(parse("GET", TOKEN_PATH, "api-version=2018-02-01", "True", false)).body.contains("resource"));
        assert!(status(parse("GET", TOKEN_PATH, "resource=x", "true", false)).body.contains("api-version"));
    }

    #[test]
    fn numbers_are_strings() {
        let token = Token { access_token: "t".into(), client_id: "c".into(), expires_on: 4600 };
        let v: serde_json::Value = serde_json::from_str(&success(&token, "r", 1000).body).unwrap();
        assert_eq!(v["expires_in"], "3600");
        assert_eq!(v["expires_on"], "4600");
        assert_eq!(v["token_type"], "Bearer");
    }
}
