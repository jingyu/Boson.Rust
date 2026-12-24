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

use clap::{arg, ArgMatches, Command};
use boson::{dht::KadNode, ImmutableBuilder, Node};

pub(crate) fn command() -> Command {
    Command::new("value")
        .about("Announce an immutable value to the Boson network")
        .arg(arg!(<VALUE> "Value data (string) to announce"))
}

pub(crate) async fn run(matches: &ArgMatches, node: &KadNode) {
    let value = matches.get_one::<String>("VALUE").unwrap();
    announce(node, value).await;
}

pub(crate) async fn announce(node: &KadNode, data: &str) {
    let value = match ImmutableBuilder::new(data.as_bytes()).build() {
        Ok(v) => v,
        Err(e) => {
            red_print!("Error building value: {e}");
            return;
        }
    };

    let valueid = value.id();
    println!(
        "Announcing value {} ({} bytes) ...",
        valueid,
        value.data().len()
    );

    match node.store_value(&value, -1, false).await {
        Ok(_) => green_println!("Value {} announced successfully.", valueid),
        Err(e) => red_print!("Failed to announce value {}: {}", valueid, e),
    }
}
