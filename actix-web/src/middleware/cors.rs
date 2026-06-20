//! For middleware documentation, see [`Cors`].

use std::{
    future::Future,
    marker::PhantomData,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll},
};

use actix_utils::future::{ready, Ready};
use futures_core::ready;
use pin_project_lite::pin_project;

use crate::{
    dev::{Service, Transform},
    http::{
        header::{
            HeaderName, HeaderValue, ACCESS_CONTROL_ALLOW_CREDENTIALS,
            ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS,
            ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_EXPOSE_HEADERS,
            ACCESS_CONTROL_MAX_AGE, ORIGIN,
        },
        Method, StatusCode,
    },
    service::{ServiceRequest, ServiceResponse},
    Error,
};

/// Middleware for CORS (Cross-Origin Resource Sharing).
///
/// # Examples
/// ```
/// use actix_web::{middleware, App};
///
/// // Allow all origins, methods, and headers (for development only!)
/// let app = App::new().wrap(middleware::Cors::permissive());
/// ```
#[derive(Debug, Clone)]
pub struct Cors {
    inner: Rc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    allowed_origin: Option<HeaderValue>,
    allowed_methods: Option<HeaderValue>,
    allowed_headers: Option<HeaderValue>,
    exposed_headers: Option<HeaderValue>,
    allow_credentials: bool,
    max_age: Option<HeaderValue>,
    vary: bool,
}

impl Cors {
    /// Constructs a permissive (development-only) CORS middleware.
    ///
    /// This sets the following CORS headers:
    /// - `Access-Control-Allow-Origin: *`
    /// - `Access-Control-Allow-Methods: GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH`
    /// - `Access-Control-Allow-Headers: *`
    /// - `Access-Control-Expose-Headers: *`
    /// - `Access-Control-Max-Age: 86400`
    ///
    /// Also responds to `OPTIONS` preflight requests with `204 No Content`.
    ///
    /// # Security
    /// This permissive configuration is intended for **development use only**. In production, you
    /// should explicitly configure allowed origins, methods, and headers.
    pub fn permissive() -> Cors {
        Cors {
            inner: Rc::new(Inner {
                allowed_origin: Some(HeaderValue::from_static("*")),
                allowed_methods: Some(HeaderValue::from_static(
                    "GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH",
                )),
                allowed_headers: Some(HeaderValue::from_static("*")),
                exposed_headers: Some(HeaderValue::from_static("*")),
                allow_credentials: false,
                max_age: Some(HeaderValue::from_static("86400")),
                vary: true,
            }),
        }
    }
}

impl Default for Cors {
    fn default() -> Self {
        Cors {
            inner: Rc::new(Inner {
                allowed_origin: None,
                allowed_methods: None,
                allowed_headers: None,
                exposed_headers: None,
                allow_credentials: false,
                max_age: None,
                vary: true,
            }),
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for Cors
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = CorsMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(CorsMiddleware {
            service,
            inner: Rc::clone(&self.inner),
        }))
    }
}

pub struct CorsMiddleware<S> {
    service: S,
    inner: Rc<Inner>,
}

impl<S, B> Service<ServiceRequest> for CorsMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = CorsFuture<S, B>;

    actix_service::forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let is_preflight = req.method() == Method::OPTIONS
            && req.headers().contains_key(ORIGIN)
            && req.headers().contains_key(
                HeaderName::from_static("access-control-request-method"),
            );

        let inner = Rc::clone(&self.inner);
        let fut = self.service.call(req);

        CorsFuture {
            fut,
            inner,
            is_preflight,
            _body: PhantomData,
        }
    }
}

pin_project! {
    pub struct CorsFuture<S: Service<ServiceRequest>, B> {
        #[pin]
        fut: S::Future,
        inner: Rc<Inner>,
        is_preflight: bool,
        _body: PhantomData<B>,
    }
}

impl<S, B> Future for CorsFuture<S, B>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    B: 'static,
{
    type Output = Result<ServiceResponse<B>, Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();
        let mut res = ready!(this.fut.poll(cx))?;

        if *this.is_preflight {
            let (req, res) = res.into_parts();
            let (res, body) = res.into_parts();
            let res = res.set_status(StatusCode::NO_CONTENT);
            let mut res = ServiceResponse::new(req, res.set_body(body));

            apply_cors_headers(&mut res, this.inner);
            return Poll::Ready(Ok(res));
        }

        apply_cors_headers(&mut res, this.inner);
        Poll::Ready(Ok(res))
    }
}

fn apply_cors_headers<B>(res: &mut ServiceResponse<B>, inner: &Inner) {
    let headers = res.headers_mut();

    if let Some(origin) = &inner.allowed_origin {
        headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    }

    if let Some(methods) = &inner.allowed_methods {
        headers.insert(ACCESS_CONTROL_ALLOW_METHODS, methods.clone());
    }

    if let Some(hdr) = &inner.allowed_headers {
        headers.insert(ACCESS_CONTROL_ALLOW_HEADERS, hdr.clone());
    }

    if let Some(hdr) = &inner.exposed_headers {
        headers.insert(ACCESS_CONTROL_EXPOSE_HEADERS, hdr.clone());
    }

    if inner.allow_credentials {
        headers.insert(
            ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
    }

    if let Some(age) = &inner.max_age {
        headers.insert(ACCESS_CONTROL_MAX_AGE, age.clone());
    }

    if inner.vary {
        let name = HeaderName::from_static("vary");
        let value = HeaderValue::from_static("Origin, Access-Control-Request-Method, Access-Control-Request-Headers");
        headers.append(name, value);
    }
}

#[cfg(test)]
mod tests {
    use actix_service::IntoService;
    use actix_utils::future::ok;

    use super::*;
    use crate::{
        http::header::{HeaderName, ORIGIN},
        test::{self, TestRequest},
        HttpResponse,
    };

    const ACCESS_CONTROL_REQUEST_METHOD: HeaderName =
        HeaderName::from_static("access-control-request-method");

    #[actix_rt::test]
    async fn permissive_sets_headers() {
        let mw = Cors::permissive()
            .new_transform(test::ok_service())
            .await
            .unwrap();

        let req = TestRequest::default().to_srv_request();
        let res = mw.call(req).await.unwrap();

        assert_eq!(
            res.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "*"
        );
        assert_eq!(
            res.headers().get(ACCESS_CONTROL_ALLOW_METHODS).unwrap(),
            "GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH"
        );
        assert_eq!(
            res.headers().get(ACCESS_CONTROL_ALLOW_HEADERS).unwrap(),
            "*"
        );
        assert_eq!(
            res.headers().get(ACCESS_CONTROL_EXPOSE_HEADERS).unwrap(),
            "*"
        );
        assert_eq!(res.headers().get(ACCESS_CONTROL_MAX_AGE).unwrap(), "86400");
    }

    #[actix_rt::test]
    async fn preflight_returns_204() {
        let srv = |req: ServiceRequest| {
            ok(req.into_response(HttpResponse::Ok().finish()))
        };
        let mw = Cors::permissive()
            .new_transform(srv.into_service())
            .await
            .unwrap();

        let req = TestRequest::default()
            .method(Method::OPTIONS)
            .insert_header((ORIGIN, HeaderValue::from_static("http://example.com")))
            .insert_header((ACCESS_CONTROL_REQUEST_METHOD, HeaderValue::from_static("POST")))
            .to_srv_request();
        let res = mw.call(req).await.unwrap();

        assert_eq!(res.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            res.headers().get(ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "*"
        );
    }
}
