# Local copy of sootmark-ese 0.1.1

Source from [Sootmark/ese](https://github.com/Sootmark/ese/tree/3570ed9280f73d0d4796ed8979a7a4e30ea022d9), distributed here under the MIT option. Copyright 2026 Cyber Experts. See LICENSE-MIT.

The original crates.io archive has SHA-256 a4d9c42c816e3f6f07c5c4794cc1bd4661977e9b2443a894b3ae3adbbbe45bdf. Only library source, attribution and a minimal non-publishable manifest are needed here.

EseTriage modifies src/long_value.rs to recover mixed compressed and plain long-value segments when every decoded length matches its span. The span ends at the next segment offset or the root's declared value length. The existing warning path handles mismatches. Run the unit tests from the repository root with the following command.

    cargo test --locked --manifest-path parser/Cargo.toml -p sootmark-ese --lib
