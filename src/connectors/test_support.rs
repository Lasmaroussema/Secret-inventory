//! Test-only mock HTTP API. It lets the HTTP connectors be exercised end to end
//! (authentication, pagination, error mapping) without real credentials.

#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Largest request head and body kept, in bytes.
const MAX_REQUEST: usize = 1 << 20;

/// One response. A request matches when the method and the path prefix match,
/// it carries every header of [`Route::when_header`] and its body contains every
/// string of [`Route::when_body`]. When several routes match, the most specific
/// one wins: the most conditions first, then the longest path.
#[derive(Clone)]
pub struct Route {
    pub method: &'static str,
    pub path: String,
    pub status: u16,
    pub body: String,
    pub headers: Vec<(&'static str, String)>,
    required_headers: Vec<(String, String)>,
    required_body: Vec<String>,
    content_type: Option<String>,
}

impl Route {
    pub fn get(path: impl Into<String>, status: u16, body: impl Into<String>) -> Route {
        Route {
            method: "GET",
            path: path.into(),
            status,
            body: body.into(),
            headers: Vec::new(),
            required_headers: Vec::new(),
            required_body: Vec::new(),
            content_type: None,
        }
    }

    pub fn post(path: impl Into<String>, status: u16, body: impl Into<String>) -> Route {
        Route::get(path, status, body).method("POST")
    }

    pub fn method(mut self, method: &'static str) -> Route {
        self.method = method;
        self
    }

    /// Add a header to the response.
    pub fn header(mut self, name: &'static str, value: impl Into<String>) -> Route {
        self.headers.push((name, value.into()));
        self
    }

    /// Require a request header (its name is matched case-insensitively).
    pub fn when_header(mut self, name: &str, value: &str) -> Route {
        self.required_headers
            .push((name.to_string(), value.to_string()));
        self
    }

    /// Require the request body to contain `needle`.
    pub fn when_body(mut self, needle: &str) -> Route {
        self.required_body.push(needle.to_string());
        self
    }

    /// Content type of the response. The default is `application/json`.
    pub fn content_type(mut self, content_type: &str) -> Route {
        self.content_type = Some(content_type.to_string());
        self
    }

    fn matches(&self, method: &str, target: &str, head: &str, body: &str) -> bool {
        self.method == method
            && target.starts_with(&self.path)
            && self
                .required_headers
                .iter()
                .all(|(name, value)| header_value(head, name).is_some_and(|found| found == value))
            && self
                .required_body
                .iter()
                .all(|needle| body.contains(needle))
    }

    fn specificity(&self) -> (usize, usize) {
        (
            self.required_headers.len() + self.required_body.len(),
            self.path.len(),
        )
    }
}

/// A running mock server.
pub struct MockApi {
    pub base_url: String,
    /// Requests received so far, as `METHOD path?query`.
    pub hits: Arc<Mutex<Vec<String>>>,
    /// The body of each request, at the same index as `hits`.
    pub bodies: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl MockApi {
    pub async fn start(routes: Vec<Route>) -> MockApi {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let bodies = Arc::new(Mutex::new(Vec::new()));
        let recorded = hits.clone();
        let recorded_bodies = bodies.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let routes = routes.clone();
                let hits = recorded.clone();
                let bodies = recorded_bodies.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buffer = [0u8; 4096];
                    // Read the request head, then the body when `Content-Length` announces one.
                    let head_end = loop {
                        if let Some(position) =
                            request.windows(4).position(|window| window == b"\r\n\r\n")
                        {
                            break position + 4;
                        }
                        if request.len() > MAX_REQUEST {
                            break request.len();
                        }
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => break request.len(),
                            Ok(read) => request.extend_from_slice(&buffer[..read]),
                        }
                    };
                    let head = String::from_utf8_lossy(&request[..head_end]).to_string();
                    let length = header_value(&head, "content-length")
                        .and_then(|value| value.parse::<usize>().ok())
                        .unwrap_or(0)
                        .min(MAX_REQUEST);
                    while request.len() < head_end + length {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => request.extend_from_slice(&buffer[..read]),
                        }
                    }
                    let body = String::from_utf8_lossy(&request[head_end..]).to_string();
                    let mut parts = head.split_whitespace();
                    let method = parts.next().unwrap_or("").to_string();
                    let target = parts.next().unwrap_or("/").to_string();
                    hits.lock().unwrap().push(format!("{method} {target}"));
                    bodies.lock().unwrap().push(body.clone());
                    let route = routes
                        .iter()
                        .filter(|route| route.matches(&method, &target, &head, &body))
                        .max_by_key(|route| route.specificity())
                        .cloned();
                    let (status, reason, body, headers, content_type) = match route {
                        Some(route) => (
                            route.status,
                            reason(route.status),
                            route.body,
                            route.headers,
                            route
                                .content_type
                                .unwrap_or_else(|| "application/json".to_string()),
                        ),
                        None => (
                            404,
                            "Not Found",
                            "{\"message\":\"no route\"}".to_string(),
                            Vec::new(),
                            "application/json".to_string(),
                        ),
                    };
                    let mut response = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        body.len()
                    );
                    for (name, value) in headers {
                        response.push_str(&format!("{name}: {value}\r\n"));
                    }
                    response.push_str("\r\n");
                    response.push_str(&body);
                    let _ = socket.write_all(response.as_bytes()).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        MockApi {
            base_url: format!("http://{address}"),
            hits,
            bodies,
            task,
        }
    }

    pub fn stop(self) {
        self.task.abort();
    }
}

/// Value of a request header, or `None` when it is absent.
fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Status",
    }
}

/// Build a `ScanContext` for connector tests.
pub fn scan_context(
    detector: &'static crate::core::detection::Detector,
) -> crate::connectors::base::ScanContext<'static> {
    crate::connectors::base::ScanContext {
        detector,
        now: chrono::Utc::now(),
        max_resources: 1_000,
    }
}

/// A source with the given provider and options.
pub fn source(
    name: &str,
    provider: &str,
    options: &[(&str, serde_json::Value)],
) -> crate::models::Source {
    crate::models::Source {
        id: None,
        name: name.to_string(),
        provider: provider.to_string(),
        options: options
            .iter()
            .map(|(key, value)| (key.to_string(), value.clone()))
            .collect(),
        enabled: true,
        origin: "test".to_string(),
        created_at: None,
    }
}
