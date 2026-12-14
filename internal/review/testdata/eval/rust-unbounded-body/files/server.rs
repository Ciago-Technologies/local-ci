use http_body_util::BodyExt;

async fn upload(req: Request<Incoming>) -> Result<Bytes> {
    let bytes = hyper::body::to_bytes(req.into_body()).await?;
    Ok(bytes)
}

async fn upload_bounded(body: Body) -> Result<Bytes> {
    let bytes = axum::body::to_bytes(body, 1024 * 1024).await?;
    Ok(bytes)
}
