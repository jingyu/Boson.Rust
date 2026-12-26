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

use std::{
    cell::RefCell,
    collections::hash_map::Entry,
    collections::HashMap,
    rc::Rc,
    sync::Arc,
};

use boson_api::{
    CryptoContext,
    CryptoIdentity,
    Id,
    Identity,
};
use crate::{
    contact::ContactType,
    Error,
    Result,
};
use super::PhotonContact;

pub(crate) struct SessionContextFactory {
    user_identity: Arc<CryptoIdentity>,
    self_context: Rc<RefCell<CryptoContext>>,
}

impl SessionContextFactory {
    pub(crate) fn new(
        user_identity: Arc<CryptoIdentity>,
        self_context: Rc<RefCell<CryptoContext>>,
    ) -> Self {
        Self {
            user_identity,
            self_context,
        }
    }

    pub(crate) fn create(&self, contact: &PhotonContact) -> Result<SessionContext> {
        let encrypted = contact.session_key().ok_or_else(|| {
            Error::invalid_state("Contact session key is missing")
        })?;
        if contact.contact_type == ContactType::Auto as i32 {
            return Err(Error::invalid_state("Auto contact has no session"));
        }

        let session_key = {
            let self_context = self.self_context.borrow();
            self_context.reset_nonce();
            self_context.decrypt(encrypted)
                .map_err(|error| Error::invalid_state(
                    format!("Failed to decrypt contact session key: {error}")
                ))?
        };
        let session_identity = Arc::new(CryptoIdentity::try_from(session_key.as_slice())
            .map_err(|error| Error::invalid_state(
                format!("Invalid contact session key: {error}")
            ))?);

        if contact.contact_type == ContactType::Channel as i32 {
            Ok(SessionContext::for_channel(
                contact.id,
                self.user_identity.clone(),
                session_identity,
            ))
        } else {
            Ok(SessionContext::for_user(
                contact.id,
                self.user_identity.clone(),
                session_identity,
            ))
        }
    }
}

/// Distinguishes one-to-one sessions from channel sessions, which keep a
/// separate crypto context per sending member.
#[derive(Clone)]
enum ContextKind {
    User,
    Channel(HashMap<Id, CryptoContext>),
}

#[derive(Clone)]
pub(crate) struct SessionContext {
    contact_id          : Id,
    user_identity       : Arc<CryptoIdentity>,
    session_identity    : Arc<CryptoIdentity>,

    rx_crypto_context   : Option<CryptoContext>,
    tx_crypto_context   : Option<CryptoContext>,
    kind                : ContextKind,
}

impl SessionContext {
    fn new(
        contact_id: Id,
        user_identity: Arc<CryptoIdentity>,
        session_identity: Arc<CryptoIdentity>,
        kind: ContextKind,
    ) -> Self {
        Self {
            contact_id,
            user_identity,
            session_identity,
            rx_crypto_context: None,
            tx_crypto_context: None,
            kind,
        }
    }

    pub(crate) fn for_user(
        userid: Id,
        user_identity: Arc<CryptoIdentity>,
        session_identity: Arc<CryptoIdentity>,
    ) -> Self {
        Self::new(userid, user_identity, session_identity, ContextKind::User)
    }

    pub(crate) fn for_channel(
        userid: Id,
        user_identity: Arc<CryptoIdentity>,
        session_identity: Arc<CryptoIdentity>,
    ) -> Self {
        Self::new(userid, user_identity, session_identity, ContextKind::Channel(HashMap::new()))
    }

    /// Uses the user's private key and the session's public key, as in the wire protocol.
    pub(crate) fn tx_crypto_context(&mut self) -> Result<&mut CryptoContext> {
        if self.tx_crypto_context.is_none() {
            let context = self
                .user_identity
                .create_crypto_context(self.session_identity.id())?;
            self.tx_crypto_context = Some(context);
        }
        Ok(self.tx_crypto_context.as_mut().unwrap())
    }

    pub(crate) fn rx_crypto_context(&mut self) -> Result<&mut CryptoContext> {

        if self.rx_crypto_context.is_none() {
            let context = self
                .session_identity
                .create_crypto_context(&self.contact_id)?;
            self.rx_crypto_context = Some(context);
        }
        Ok(self.rx_crypto_context.as_mut().unwrap())
    }

    pub(crate) fn rx_crypto_context_for(&mut self, sender: &Id) -> Result<&mut CryptoContext> {
        if sender == &self.contact_id {
            return self.rx_crypto_context();
        }

        match &mut self.kind {
            ContextKind::User => Err(Error::invalid_input(
                "Invalid sender: the sender should be the contact",
            )),
            ContextKind::Channel(contexts) => match contexts.entry(*sender) {
                Entry::Occupied(entry) => Ok(entry.into_mut()),
                Entry::Vacant(entry) => {
                    let context = self.session_identity.create_crypto_context(sender)?;
                    Ok(entry.insert(context))
                }
            },
        }
    }
}

impl Identity for SessionContext {
    fn id(&self) -> &Id {
        self.session_identity.id()
    }

    fn sign(&self, data: &[u8]) -> boson_api::ApiResult<Vec<u8>> {
        self.session_identity.sign(data)
    }

    fn sign_into(&self, data: &[u8], sig: &mut [u8]) -> boson_api::ApiResult<usize> {
        self.session_identity.sign_into(data, sig)
    }

    fn verify(&self, data: &[u8], sig: &[u8]) -> boson_api::ApiResult<bool> {
        self.session_identity.verify(data, sig)
    }

    fn encrypt(&self, rec: &Id, plain: &[u8]) -> boson_api::ApiResult<Vec<u8>> {
        self.session_identity.encrypt(rec, plain)
    }

    fn decrypt(&self, sender: &Id, cipher: &[u8]) -> boson_api::ApiResult<Vec<u8>> {
        self.session_identity.decrypt(sender, cipher)
    }

    fn encrypt_into(
        &self,
        recipient: &Id,
        plain: &[u8],
        cipher: &mut [u8],
    ) -> boson_api::ApiResult<usize> {
        self.session_identity.encrypt_into(recipient, plain, cipher)
    }

    fn decrypt_into(
        &self,
        sender: &Id,
        cipher: &[u8],
        plain: &mut [u8],
    ) -> boson_api::ApiResult<usize> {
        self.session_identity.decrypt_into(sender, cipher, plain)
    }

    fn encrypt_with_nonce(
        &self,
        rec: &Id,
        nonce: &[u8],
        plain: &[u8],
    ) -> boson_api::ApiResult<Vec<u8>> {
        self.session_identity.encrypt_with_nonce(rec, nonce, plain)
    }

    fn decrypt_with_nonce(
        &self,
        sender: &Id,
        nonce: &[u8],
        cipher: &[u8],
    ) -> boson_api::ApiResult<Vec<u8>> {
        self.session_identity.decrypt_with_nonce(sender, nonce, cipher)
    }

    fn encrypt_with_nonce_into(
        &self,
        recipient: &Id,
        nonce: &[u8],
        plain: &[u8],
        cipher: &mut [u8],
    ) -> boson_api::ApiResult<usize> {
        self.session_identity
            .encrypt_with_nonce_into(recipient, nonce, plain, cipher)
    }

    fn decrypt_with_nonce_into(
        &self,
        sender: &Id,
        nonce: &[u8],
        cipher: &[u8],
        plain: &mut [u8],
    ) -> boson_api::ApiResult<usize> {
        self.session_identity
            .decrypt_with_nonce_into(sender, nonce, cipher, plain)
    }

    fn create_crypto_context(&self, id: &Id) -> boson_api::ApiResult<CryptoContext> {
        self.session_identity.create_crypto_context(id)
    }
}

#[cfg(test)]
#[path = "../unitests/test_session_context.rs"]
mod test_session_context;
