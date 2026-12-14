//! Obfuscation layer interface
//!
//! The obfuscation layer does not change data content, only its external

use async_trait::async_trait;
use std::io;

pub mod fragment;
pub mod jitter;
pub mod noise;
pub mod padding;
pub mod range;
pub mod vision;

/// Obfuscation layer interface
#[allow(clippy::double_must_use)] // async_trait expands to a must_use impl over an already-must_use Result
#[async_trait]
pub trait ObfuscationLayer: Send {
    /// Called before uplink data is sent
    async fn pre_send(
        &mut self, data: &[u8], ctx: &ObfContext<'_>,
    ) -> io::Result<Vec<u8>>;
    /// Called after downlink data is received
    async fn post_recv(
        &mut self, data: &[u8], ctx: &ObfContext<'_>,
    ) -> io::Result<Vec<u8>>;
    /// Whether this obfuscation layer needs HTTP request context
    fn needs_http_ctx(&self) -> bool {
        false
    }
    fn name(&self) -> &'static str;
}

/// Obfuscation context: carries cross-layer information
pub struct ObfContext<'a> {
    /// URL of the current HTTP request (used by XPadding)
    pub request_url: Option<&'a str>,
    /// Whether the current packet is the first or a subsequent one
    pub is_first: bool,
    /// Current packet sequence number (packet-up mode)
    pub seq: Option<u64>,
    /// HTTP response headers (for downlink padding validation)
    pub response_headers: Option<&'a http::HeaderMap>,
}

/// Obfuscation chain: chains multiple obfuscation layers in order.
///
/// `pre_send` runs forward in insertion order, `post_recv` runs in reverse,
/// ensuring data goes through symmetric obfuscation/de-obfuscation.
pub struct ObfuscationChain {
    layers: Vec<Box<dyn ObfuscationLayer>>,
}

impl ObfuscationChain {
    /// Create an empty obfuscation chain.
    pub fn new() -> Self {
        Self { layers: Vec::new() }
    }

    /// Append an obfuscation layer, returning `self` for chaining.
    pub fn with_layer(mut self, layer: Box<dyn ObfuscationLayer>) -> Self {
        self.layers.push(layer);
        self
    }

    /// Whether there are no obfuscation layers.
    pub fn is_empty(&self) -> bool {
        self.layers.is_empty()
    }

    /// Number of obfuscation layers.
    pub fn len(&self) -> usize {
        self.layers.len()
    }

    /// Before uplink send: run each layer's `pre_send` in insertion order.
    pub async fn pre_send(
        &mut self, data: &[u8], ctx: &ObfContext<'_>,
    ) -> io::Result<Vec<u8>> {
        let mut buf = data.to_vec();
        for layer in &mut self.layers {
            buf = layer.pre_send(&buf, ctx).await?;
        }
        Ok(buf)
    }

    /// After downlink receive: run each layer's `post_recv` in reverse order.
    pub async fn post_recv(
        &mut self, data: &[u8], ctx: &ObfContext<'_>,
    ) -> io::Result<Vec<u8>> {
        let mut buf = data.to_vec();
        for layer in self.layers.iter_mut().rev() {
            buf = layer.post_recv(&buf, ctx).await?;
        }
        Ok(buf)
    }
}

impl Default for ObfuscationChain {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod chain_tests {
    use super::*;

    /// Test obfuscation layer that records call order
    struct OrderLayer {
        name: &'static str,
        calls: Arc<Mutex<Vec<String>>>,
    }

    impl OrderLayer {
        fn new(name: &'static str, calls: Arc<Mutex<Vec<String>>>) -> Self {
            Self { name, calls }
        }
    }

    #[async_trait]
    impl ObfuscationLayer for OrderLayer {
        async fn pre_send(
            &mut self, data: &[u8], _ctx: &ObfContext<'_>,
        ) -> io::Result<Vec<u8>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("pre_send:{}", self.name));
            // prefix data to identify the layer it passed through
            let mut out = format!("[{}]", self.name).into_bytes();
            out.extend_from_slice(data);
            Ok(out)
        }

        async fn post_recv(
            &mut self, data: &[u8], _ctx: &ObfContext<'_>,
        ) -> io::Result<Vec<u8>> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("post_recv:{}", self.name));
            // remove the prefix to restore the data
            let prefix = format!("[{}]", self.name).into_bytes();
            if data.starts_with(&prefix) {
                Ok(data[prefix.len()..].to_vec())
            } else {
                Ok(data.to_vec())
            }
        }

        fn name(&self) -> &'static str {
            self.name
        }
    }

    use std::sync::{Arc, Mutex};

    fn make_ctx() -> ObfContext<'static> {
        ObfContext {
            request_url: None,
            is_first: true,
            seq: None,
            response_headers: None,
        }
    }

    #[tokio::test]
    async fn empty_chain_passes_through() {
        let mut chain = ObfuscationChain::new();
        assert!(chain.is_empty());
        assert_eq!(chain.len(), 0);

        let ctx = make_ctx();
        let data = b"hello";
        let sent = chain.pre_send(data, &ctx).await.unwrap();
        assert_eq!(sent, data);

        let recv = chain.post_recv(data, &ctx).await.unwrap();
        assert_eq!(recv, data);
    }

    #[tokio::test]
    async fn single_layer_roundtrip() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut chain = ObfuscationChain::new()
            .with_layer(Box::new(OrderLayer::new("A", calls.clone())));
        assert!(!chain.is_empty());
        assert_eq!(chain.len(), 1);

        let ctx = make_ctx();
        let original = b"payload";
        let sent = chain.pre_send(original, &ctx).await.unwrap();
        assert_eq!(sent, b"[A]payload");

        let mut chain2 = ObfuscationChain::new()
            .with_layer(Box::new(OrderLayer::new("A", calls.clone())));
        let recv = chain2.post_recv(&sent, &ctx).await.unwrap();
        assert_eq!(recv, original);
    }

    #[tokio::test]
    async fn multi_layer_pre_send_order_is_forward() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut chain = ObfuscationChain::new()
            .with_layer(Box::new(OrderLayer::new("L1", calls.clone())))
            .with_layer(Box::new(OrderLayer::new("L2", calls.clone())))
            .with_layer(Box::new(OrderLayer::new("L3", calls.clone())));

        let ctx = make_ctx();
        let sent = chain.pre_send(b"data", &ctx).await.unwrap();
        // L1 first -> [L1]data, L2 -> [L2][L1]data, L3 -> [L3][L2][L1]data
        assert_eq!(sent, b"[L3][L2][L1]data");

        let recorded = calls.lock().unwrap().clone();
        assert_eq!(recorded, vec!["pre_send:L1", "pre_send:L2", "pre_send:L3"]);
    }

    #[tokio::test]
    async fn multi_layer_post_recv_order_is_reverse() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut chain = ObfuscationChain::new()
            .with_layer(Box::new(OrderLayer::new("L1", calls.clone())))
            .with_layer(Box::new(OrderLayer::new("L2", calls.clone())))
            .with_layer(Box::new(OrderLayer::new("L3", calls.clone())));

        let ctx = make_ctx();
        // simulated data after pre_send: [L3][L2][L1]data
        let sent = b"[L3][L2][L1]data";
        let recv = chain.post_recv(sent, &ctx).await.unwrap();
        assert_eq!(recv, b"data");

        let recorded = calls.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec!["post_recv:L3", "post_recv:L2", "post_recv:L1"]
        );
    }

    #[tokio::test]
    async fn full_roundtrip_multi_layer() {
        let ctx = make_ctx();
        let original = b"round-trip test";

        // pre_send
        let mut send_chain = ObfuscationChain::new()
            .with_layer(Box::new(OrderLayer::new(
                "X",
                Arc::new(Mutex::new(Vec::new())),
            )))
            .with_layer(Box::new(OrderLayer::new(
                "Y",
                Arc::new(Mutex::new(Vec::new())),
            )));
        let sent = send_chain.pre_send(original, &ctx).await.unwrap();

        // post_recv with a fresh chain (same layer order)
        let mut recv_chain = ObfuscationChain::new()
            .with_layer(Box::new(OrderLayer::new(
                "X",
                Arc::new(Mutex::new(Vec::new())),
            )))
            .with_layer(Box::new(OrderLayer::new(
                "Y",
                Arc::new(Mutex::new(Vec::new())),
            )));
        let recv = recv_chain.post_recv(&sent, &ctx).await.unwrap();

        assert_eq!(recv, original);
    }

    #[tokio::test]
    async fn default_is_empty() {
        let chain = ObfuscationChain::default();
        assert!(chain.is_empty());
        assert_eq!(chain.len(), 0);
    }
}
