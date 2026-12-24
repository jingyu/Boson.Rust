// Copyright (c) 2026 -      bosonnetwork.io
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

use crate::{HiggsError, Result};

const MAX_FRAME_SIZE: usize = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    Event { name: String, data: String },
    Cursor(String),
    Retry(u64),
}

#[derive(Default)]
pub(crate) struct Parser {
    line: Vec<u8>,
    after_cr: bool,
    name: String,
    data: Option<String>,
    id: Option<String>,
}

impl Parser {
    pub(crate) fn feed(&mut self, chunk: &[u8]) -> Result<Vec<Frame>> {
        let mut frames = Vec::new();
        for &byte in chunk {
            match byte {
                b'\n' if self.after_cr => self.after_cr = false,
                b'\r' | b'\n' => {
                    self.after_cr = byte == b'\r';
                    self.end_line(&mut frames)?;
                    self.line.clear();
                }
                _ => {
                    self.after_cr = false;
                    if self.line.len() == MAX_FRAME_SIZE {
                        return Err(HiggsError::Protocol("SSE line exceeds size limit"));
                    }
                    self.line.push(byte);
                }
            }
        }
        Ok(frames)
    }

    fn end_line(&mut self, frames: &mut Vec<Frame>) -> Result<()> {
        if self.line.is_empty() {
            if let Some(data) = self.data.take() {
                frames.push(Frame::Event {
                    name: std::mem::take(&mut self.name),
                    data,
                });
            } else {
                self.name.clear();
            }
            if let Some(id) = self.id.take() {
                frames.push(Frame::Cursor(id));
            }
            return Ok(());
        }

        let line = String::from_utf8_lossy(&self.line);
        let (field, value) = line.split_once(':').unwrap_or((&line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => self.name = value.to_owned(),
            "data" => {
                if let Some(data) = &mut self.data {
                    if data.len() + value.len() + 1 > MAX_FRAME_SIZE {
                        return Err(HiggsError::Protocol("SSE event exceeds size limit"));
                    }
                    data.push('\n');
                    data.push_str(value);
                } else {
                    self.data = Some(value.to_owned());
                }
            }
            "id" if !value.contains('\0') => self.id = Some(value.to_owned()),
            "retry" if value.bytes().all(|byte| byte.is_ascii_digit()) => {
                if let Ok(millis) = value.parse() {
                    frames.push(Frame::Retry(millis));
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_lines_and_commits_cursor_at_event_boundary() {
        let mut parser = Parser::default();
        assert_eq!(
            parser.feed(b": heartbeat\r\nretry: 500\r").unwrap(),
            [Frame::Retry(500)]
        );
        assert!(
            parser
                .feed(b"\nid: 2\r\nevent: update\r\ndata: fir")
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            parser.feed(b"st\rdata: second\n\n").unwrap(),
            [
                Frame::Event {
                    name: "update".to_owned(),
                    data: "first\nsecond".to_owned()
                },
                Frame::Cursor("2".to_owned()),
            ],
        );
    }
}
