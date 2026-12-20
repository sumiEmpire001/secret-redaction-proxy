# Secret Redaction Proxy

A small C++11 redaction core for log and diagnostic text. The library recognizes the labels `password`, `token`, `api_key`, and `secret` (case-insensitive) followed by `=`, then masks the value until a supported delimiter.

## Build and test

```sh
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

## Safety and limitations

The implementation is bounded to 4096 input/output bytes and leaves the caller's output unchanged on validation failure. It is a narrow key/value scrubber, not a general secret detector: it does not parse JSON, URL-encoded bodies, multiline structured values, binary data, or arbitrary credential formats. It does not provide encryption, authentication, proxy transport, or secure memory erasure. Do not treat it as the only control protecting secrets. Review logs before production use and add format-specific tests for the actual application.
