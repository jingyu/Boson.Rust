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
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

pub struct Data<T, E> {
    result: Option<Result<T, E>>,
    waker: Option<Waker>,
    completed: bool,
}

impl<T, E> Data<T, E> {
    fn new() -> Self {
        Self {
            result: None,
            waker: None,
            completed: false,
        }
    }

    fn result(&mut self) -> Result<T, E> {
        self.result.take().unwrap()
    }

    fn complete(&mut self, result: Result<T, E>) {
        self.result = Some(result);
        self.completed = true;
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    fn is_completed(&self) -> bool {
        self.completed
    }

    fn set_waker(&mut self, waker: Waker) {
        self.waker = Some(waker);
        self.completed = false;
    }
}

pub struct PromiseFuture<T, E>(Arc<Mutex<Data<T, E>>>);

impl<T, E> Unpin for PromiseFuture<T, E> {}
impl<T, E> Clone for PromiseFuture<T, E> {
    fn clone(&self) -> PromiseFuture<T, E> {
        Self(self.0.clone())
    }
}

impl<T, E> From<&Promise<T, E>> for PromiseFuture<T, E> {
    fn from(promise: &Promise<T, E>) -> Self {
        PromiseFuture(promise.result.clone())
    }
}

impl<T, E> Future for PromiseFuture<T, E> {
    type Output = Result<T, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut data = self.0.lock().unwrap();
        if data.is_completed() {
            Poll::Ready(data.result())
        } else {
            data.set_waker(cx.waker().clone());
            Poll::Pending
        }
    }
}

#[derive(Clone)]
pub struct Promise<T, E> {
    result: Arc<Mutex<Data<T, E>>>,
}

impl<T, E> Promise<T, E> {
    fn new() -> Self {
        Self {
            result: Arc::new(Mutex::new(Data::<T, E>::new())),
        }
    }

    fn future(&self) -> PromiseFuture<T, E> {
        PromiseFuture(self.result.clone())
    }

    pub fn pair() -> (Self, PromiseFuture<T, E>) {
        let promise = Self::new();
        let future = promise.future();
        (promise, future)
    }

    pub fn complete(&self, result: Result<T, E>) {
        self.result.lock().unwrap().complete(result);
    }
}
