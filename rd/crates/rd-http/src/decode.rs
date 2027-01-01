//! Streaming gzip/deflate/brotli decoders (docs/rust-gpui/12-networking-http.md §9).

use std::io::Write;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use flate2::write::{DeflateDecoder, GzDecoder, ZlibDecoder};
use futures::stream::Stream;

use crate::error::HttpError;
use crate::response::{BodyStream, ResponseBody};

enum Decoder {
    Gzip(GzDecoder<Vec<u8>>),
    Zlib(ZlibDecoder<Vec<u8>>),
    RawDeflate(DeflateDecoder<Vec<u8>>),
    /// Deflate is sniffed on the first bytes: zlib header vs raw.
    DeflateAuto(Vec<u8>),
    Brotli(Box<brotli::DecompressorWriter<Vec<u8>>>),
}

fn looks_like_zlib(data: &[u8]) -> bool {
    if data.len() < 2 {
        return false;
    }
    let cmf = data[0];
    let flg = data[1];
    (cmf & 0x0f) == 8 && ((cmf as u16) * 256 + flg as u16) % 31 == 0
}

impl Decoder {
    fn write(&mut self, chunk: &[u8]) -> Result<(), String> {
        match self {
            Self::Gzip(d) => d.write_all(chunk).map_err(|e| e.to_string()),
            Self::Zlib(d) => d.write_all(chunk).map_err(|e| e.to_string()),
            Self::RawDeflate(d) => d.write_all(chunk).map_err(|e| e.to_string()),
            Self::Brotli(d) => d.write_all(chunk).map_err(|e| e.to_string()),
            Self::DeflateAuto(head) => {
                head.extend_from_slice(chunk);
                if head.len() >= 2 {
                    let data = std::mem::take(head);
                    let mut dec = if looks_like_zlib(&data) {
                        Self::Zlib(ZlibDecoder::new(Vec::new()))
                    } else {
                        Self::RawDeflate(DeflateDecoder::new(Vec::new()))
                    };
                    dec.write(&data)?;
                    *self = dec;
                }
                Ok(())
            }
        }
    }

    fn take_output(&mut self) -> Vec<u8> {
        match self {
            Self::Gzip(d) => std::mem::take(d.get_mut()),
            Self::Zlib(d) => std::mem::take(d.get_mut()),
            Self::RawDeflate(d) => std::mem::take(d.get_mut()),
            Self::Brotli(d) => std::mem::take(d.get_mut()),
            Self::DeflateAuto(_) => Vec::new(),
        }
    }

    fn finish(self) -> Result<Vec<u8>, String> {
        match self {
            Self::Gzip(mut d) => {
                let mut out = std::mem::take(d.get_mut());
                let rest = d.finish().map_err(|e| e.to_string())?;
                out.extend(rest);
                Ok(out)
            }
            Self::Zlib(mut d) => {
                let mut out = std::mem::take(d.get_mut());
                let rest = d.finish().map_err(|e| e.to_string())?;
                out.extend(rest);
                Ok(out)
            }
            Self::RawDeflate(mut d) => {
                let mut out = std::mem::take(d.get_mut());
                let rest = d.finish().map_err(|e| e.to_string())?;
                out.extend(rest);
                Ok(out)
            }
            Self::Brotli(mut d) => {
                let mut out = std::mem::take(d.get_mut());
                let _ = d.flush();
                let rest = match d.into_inner() {
                    Ok(w) | Err(w) => w,
                };
                out.extend(rest);
                Ok(out)
            }
            Self::DeflateAuto(head) => {
                if head.is_empty() {
                    Ok(Vec::new())
                } else {
                    Err("truncated deflate stream".to_string())
                }
            }
        }
    }
}

struct DecodeStream {
    inner: BodyStream,
    decoder: Option<Box<Decoder>>,
    done: bool,
}

impl Unpin for DecodeStream {}

impl Stream for DecodeStream {
    type Item = Result<Bytes, HttpError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.done {
            return Poll::Ready(None);
        }
        loop {
            match this.inner.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(e))) => {
                    this.done = true;
                    return Poll::Ready(Some(Err(e)));
                }
                Poll::Ready(Some(Ok(chunk))) => {
                    let Some(dec) = this.decoder.as_mut() else {
                        this.done = true;
                        return Poll::Ready(None);
                    };
                    if let Err(msg) = dec.write(&chunk) {
                        this.done = true;
                        return Poll::Ready(Some(Err(HttpError::Decode(msg))));
                    }
                    let out = dec.take_output();
                    if !out.is_empty() {
                        return Poll::Ready(Some(Ok(Bytes::from(out))));
                    }
                }
                Poll::Ready(None) => {
                    this.done = true;
                    let Some(dec) = this.decoder.take() else {
                        return Poll::Ready(None);
                    };
                    return match dec.finish() {
                        Ok(out) if !out.is_empty() => Poll::Ready(Some(Ok(Bytes::from(out)))),
                        Ok(_) => Poll::Ready(None),
                        Err(msg) => Poll::Ready(Some(Err(HttpError::Decode(msg)))),
                    };
                }
            }
        }
    }
}

/// True when `Content-Encoding` contains at least one encoding we can decode.
pub fn has_supported_encoding(encoding: &str) -> bool {
    encoding.split(',').map(str::trim).any(|enc| {
        matches!(
            enc.to_ascii_lowercase().as_str(),
            "gzip" | "x-gzip" | "br" | "deflate" | "x-deflate"
        )
    })
}

/// Wrap `body` with a streaming decoder for the `Content-Encoding` header value.
pub fn decode_body(body: ResponseBody, encoding: &str) -> ResponseBody {
    let tokens: Vec<&str> = encoding
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    let mut current = body;
    for enc in tokens.iter().rev() {
        let decoder = match enc.to_ascii_lowercase().as_str() {
            "gzip" | "x-gzip" => Some(Decoder::Gzip(GzDecoder::new(Vec::new()))),
            "br" => Some(Decoder::Brotli(Box::new(brotli::DecompressorWriter::new(
                Vec::new(),
                4096,
            )))),
            "deflate" | "x-deflate" => Some(Decoder::DeflateAuto(Vec::new())),
            "identity" => None,
            other => {
                tracing::debug!(encoding = other, "ignoring unknown content-encoding");
                None
            }
        };
        if let Some(decoder) = decoder {
            current = ResponseBody::Stream(Box::pin(DecodeStream {
                inner: current.stream(),
                decoder: Some(Box::new(decoder)),
                done: false,
            }));
        }
    }
    current
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::stream;

    fn gzip_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn zlib_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn raw_deflate_bytes(data: &[u8]) -> Vec<u8> {
        let mut enc =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn brotli_bytes(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = brotli::CompressorWriter::new(&mut out, 4096, 5, 22);
            enc.write_all(data).unwrap();
        }
        out
    }

    fn body_chunks(data: &[u8], chunk_size: usize) -> ResponseBody {
        let chunks: Vec<Result<Bytes, HttpError>> = data
            .chunks(chunk_size)
            .map(|c| Ok(Bytes::copy_from_slice(c)))
            .collect();
        ResponseBody::Stream(Box::pin(stream::iter(chunks)))
    }

    #[tokio::test]
    async fn gzip_round_trip_buffered_and_chunked() {
        let payload = b"hello gzip world, repeated repeated repeated";
        let compressed = gzip_bytes(payload);
        let text = decode_body(ResponseBody::from_bytes(compressed.clone()), "gzip")
            .text()
            .await
            .unwrap();
        assert_eq!(text.as_bytes(), payload);
        let streamed = decode_body(body_chunks(&compressed, 3), "x-gzip")
            .text()
            .await
            .unwrap();
        assert_eq!(streamed.as_bytes(), payload);
    }

    #[tokio::test]
    async fn deflate_handles_zlib_and_raw() {
        let payload = b"deflate payload data data data";
        let z = zlib_bytes(payload);
        let r = raw_deflate_bytes(payload);
        assert_eq!(
            decode_body(body_chunks(&z, 2), "deflate")
                .text()
                .await
                .unwrap()
                .as_bytes(),
            payload
        );
        assert_eq!(
            decode_body(body_chunks(&r, 2), "deflate")
                .text()
                .await
                .unwrap()
                .as_bytes(),
            payload
        );
    }

    #[tokio::test]
    async fn brotli_round_trip() {
        let payload = b"brotli compressed payload payload payload";
        let compressed = brotli_bytes(payload);
        let text = decode_body(body_chunks(&compressed, 4), "br")
            .text()
            .await
            .unwrap();
        assert_eq!(text.as_bytes(), payload);
    }

    #[tokio::test]
    async fn corrupt_gzip_surfaces_decode_error() {
        let err = decode_body(ResponseBody::from_bytes(&b"not gzip at all"[..]), "gzip")
            .bytes()
            .await
            .unwrap_err();
        assert!(matches!(err, HttpError::Decode(_)));
    }
}
