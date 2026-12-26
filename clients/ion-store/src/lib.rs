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

//! Client for the Boson IonStore object storage service.

#![allow(missing_docs)]

mod auth;
mod client;
mod errors;
mod get_request;
mod ion_object;
mod options;
mod put_request;

pub use {
    client::{Client, IonStore},
    errors::{
        DecryptionError, Error, ErrorKind, ForbiddenError, InvalidRequestError, IonStoreError,
        IonStoreException, IonStoreIOError, IonStoreServerError, MetabaseError,
        ObjectIntegrityError, ObjectNotFoundError, ObjectTooLargeError, PeerNotFoundError,
        PeerRequestError, PeerResponseError, QuotaExceededError, RateLimitError, Result,
        ServiceBusyError, TtlExceededError, UnauthorizedError, NO_ERROR_CODE, NO_HTTP_STATUS,
    },
    get_request::GetRequest,
    ion_object::{BytesIonObject, IonObject, PaginatedResult},
    options::Options,
    put_request::{PutContent, PutRequest},
};

