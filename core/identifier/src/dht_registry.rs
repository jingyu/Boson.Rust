// Copyright (c) 2023 -      bosonnetwork.io
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

use std::sync::Arc;

use boson_api::{
    errors::{ArgumentError, StateError},
    CryptoIdentity, Id, Identity, Node, Result, SignedBuilder,
};

use super::{
    CachedResolver, Card, DHTResolver, PublishedCard, Registry, RegistryResolver, ResolutionCache,
    ResolutionOptions, ResolutionResult, Resolver,
};

pub struct DHTRegistry<N> {
    node: Arc<N>,
    resolver: CachedResolver<DHTResolver<N>>,
}

impl<N> DHTRegistry<N> {
    pub fn new(node: Arc<N>, cache: Option<Arc<dyn ResolutionCache>>) -> Self {
        let base = DHTResolver::new(node.clone());
        Self {
            node,
            resolver: CachedResolver::new(base, cache),
        }
    }

    pub fn resolver(&self) -> &CachedResolver<DHTResolver<N>> {
        &self.resolver
    }
}

impl<N: Node> DHTRegistry<N> {
    /// Stores a card at an explicitly selected version.
    pub async fn register(
        &self,
        identity: &CryptoIdentity,
        card: &Card,
        version: i32,
    ) -> Result<()> {
        if version < 0 {
            return Err(ArgumentError::new("version must be non-negative"));
        }
        if identity.id() != card.id() {
            return Err(ArgumentError::new("identity id does not match card id"));
        }
        if !card.is_genuine() {
            return Err(StateError::new("card is not genuine"));
        }

        let data: Vec<u8> = card.into();
        let value = SignedBuilder::new(&data)
            .with_keypair(identity.signature_key())
            .with_sequence_number(version)
            .build()?;

        self.node
            .store_value(&value, version, true)
            .await
            .map_err(Into::into)
    }
}

impl<N: Node> Registry for DHTRegistry<N> {
    async fn publish(
        &self,
        identity: &CryptoIdentity,
        card: &Card,
        last_version: i32,
    ) -> Result<i32> {
        if identity.id() != card.id() {
            return Err(ArgumentError::new("identity id does not match card id"));
        }
        if !card.is_genuine() {
            return Err(StateError::new("card is not genuine"));
        }

        let kept = self.node.get_value(card.id()).await.map_err(Into::into)?;
        let found = self
            .node
            .find_value(card.id(), -1, None)
            .await
            .ok()
            .flatten();
        let highest = last_version
            .max(kept.map(|value| value.sequence_number()).unwrap_or(-1))
            .max(found.map(|value| value.sequence_number()).unwrap_or(-1));
        let version = highest
            .checked_add(1)
            .ok_or_else(|| ArgumentError::new("card version is exhausted"))?;

        self.register(identity, card, version).await?;
        self.resolver.invalidate(card.id());
        Ok(version)
    }

    async fn get_published(&self, id: &Id) -> Result<Option<PublishedCard>> {
        Ok(self
            .node
            .get_value(id)
            .await
            .map_err(Into::into)?
            .map(|value| {
                let card = Card::try_from(value.data()).ok();
                PublishedCard::new(value.sequence_number(), card)
            }))
    }

    async fn unpublish(&self, id: &Id) -> Result<bool> {
        let removed = self.node.remove_value(id).await.map_err(Into::into)?;
        self.resolver.invalidate(id);
        Ok(removed)
    }

    async fn resolve(&self, id: &Id, force: bool) -> Result<ResolutionResult<Card>> {
        let options = ResolutionOptions {
            use_cache: !force,
            ..ResolutionOptions::default()
        };
        self.resolver.resolve(id, Some(options)).await
    }
}

impl<N: Node> RegistryResolver for DHTRegistry<N> {
    type Resolver = CachedResolver<DHTResolver<N>>;

    fn resolver(&self) -> &Self::Resolver {
        &self.resolver
    }
}
