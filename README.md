# blood-syslog

A pure-Blood, zero-`unsafe`, capability-free (`caps: []`) Sans-I/O syslog codec (`namespace syslog`) covering RFC 5424 messages and structured data, RFC 3164 (BSD) syslog messages, format auto-detection, and RFC 6587 TCP/TLS stream framing.

## Install

Requires Blood `0.0.22` (`blood --version`).

Add `syslog` to your Blood project:

```sh
blood pkg add github:travisjeffery/blood-syslog@v0.1.0 --name syslog
blood pkg lock
```

> Note: Blood `0.0.22` requires fetched package names to be lower-case ASCII words (no hyphens), so `--name syslog` matches `package.blood` (`name: "syslog"`). Because `syslog` declares `caps: []` and has zero runtime dependencies, no capability grants are required.

## Usage

All examples below are compiled and verified in [examples/src/main.blood](examples/src/main.blood) and [examples/src/main_tests.blood](examples/src/main_tests.blood).

### Parsing and formatting RFC 5424 messages with structured data and UTF-8 BOM

```blood
let raw = std.bytes.Bytes.new()
raw.push_str("<165>1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 [exampleSDID@32473 iut=\"3\" eventSource=\"Application\" eventID=\"1011\"] ")
raw.push_byte(0xEF)
raw.push_byte(0xBB)
raw.push_byte(0xBF)
raw.push_str("An application event log entry...")

let msg = syslog.parse_rfc5424_bytes(raw)?
let event_src = msg.structured_data.param_view("exampleSDID@32473", "eventSource") ?? "-"
let body = msg.msg.text_view() ?? ""
let wire = msg.format_bytes()? // exact byte-for-byte round-trip
```

### Building structured RFC 5424 messages (IANA §7 elements + escaped parameters)

```blood
let ts = syslog.Timestamp.utc(2026, 12, 28, 15, 30, 0)?
    .with_millis(250)?
    .with_offset(syslog.TimeOffset.Fixed { negative: true, hours: 5, minutes: 0 })?

let msg = syslog.Rfc5424Message.new(syslog.Priority.new(.Local4, .Notice))
    .with_timestamp(ts)
    .with_hostname("edge-01.example.net")
    .with_app_name("gateway")
    .with_proc_id("4821")
    .with_msg_id("AUTH-OK")
    .with_sd_element(syslog.sd_time_quality(syslog.TimeQuality {
        tz_known: true
        sync: .Synced { accuracy_us: .Some(500) }
    }))
    .with_sd_element(syslog.sd_origin(syslog.Origin {
        ips: ["192.0.2.10"]
        enterprise_id: .Some("32473")
        software: .Some("gateway")
        sw_version: .Some("1.4.2")
    }))
    .with_sd_element(
        syslog.SdElement.new("audit@32473")
            .with_param("actor", "alice")
            .with_param("note", "path=\"C:\\logs\\app]\"")
    )
    .with_msg("session established")

let wire = msg.format()?
```

### Auto-detecting RFC 5424 vs RFC 3164 and upgrading BSD messages

```blood
let bsd_line = "<34>Oct 11 22:14:15 mymachine su: 'su root' failed for lonvick on /dev/pts/8"
let auto_msg = syslog.parse(bsd_line)?
let upgraded = match auto_msg {
    .Rfc3164(m) => m.to_rfc5424(2026, .Utc)?
    .Rfc5424(m) => m
}
let wire5424 = upgraded.format()?
// "<34>1 2026-10-11T22:14:15Z mymachine su - - - 'su root' failed for lonvick on /dev/pts/8"
```

### RFC 6587 Sans-I/O TCP/TLS stream framing

```blood
let m1 = syslog.parse("<165>1 2003-08-24T05:14:15.000003-07:00 192.0.2.1 myproc 8710 - - %% first")?
let m2 = syslog.parse("<34>Oct 11 22:14:15 mymachine sshd[99]: second")?

let stream = std.bytes.Bytes.new()
syslog.encode_message_frame_into(m1, .OctetCounting, syslog.FormatOptions.default(), mut stream)?
syslog.encode_message_frame_into(m2, .NonTransparent(.Lf), syslog.FormatOptions.default(), mut stream)?

let dec = syslog.FrameDecoder.new(.Auto(.Lf))
dec.feed(stream)
while dec.next_message(syslog.ParseOptions.strict())? is .Some(msg) {
    // Handle decoded RFC 5424 or RFC 3164 message
}
```

See [examples/src/main.blood](examples/src/main.blood) for a complete runnable program.

## API Overview

### Priority, Facility, and Severity (`src/pri.blood`)

- `Facility` (all 24 RFC 5424 / RFC 3164 facilities `Kern`..`Local7`), `Severity` (`Emergency`..`Debug`), and `Priority { facility, severity }`.
- `Facility.from_u8`, `Facility.from_name` (case-insensitive with standard aliases like `"cron"`, `"security"`, `"logaudit"`), `Facility.code`, `Facility.name`.
- `Severity.from_u8`, `Severity.from_name` (with aliases like `"emergency"`, `"panic"`, `"warn"`, `"informational"`), `Severity.code`, `Severity.name`.
- `Priority.new`, `Priority.from_u8` (`0..=191`), `Priority.default_rfc3164` (`<13>`), `Priority.parse`, `Priority.code`, `Priority.format`, `Priority.format_into`.

### Timestamps (`src/timestamp.blood`)

- **RFC 5424 (`Timestamp`, `TimeOffset`):** strict ISO 8601 / RFC 3339 subset per RFC 5424 §6.2.3 with full Gregorian leap-year validation, rejection of leap seconds (`:60`, RFC 5424 §6.2.3.1), lossless preservation of `0..=6` fractional digits, and distinct `.Utc` (`Z`), `.UnknownLocal` (`-00:00`), and `.Fixed { negative, hours, minutes }` (`±HH:MM`) offsets. Includes `Timestamp.parse`, `Timestamp.parse_bytes`, `Timestamp.parse_lenient`, `Timestamp.format`, `Timestamp.format_into`, `Timestamp.to_bsd`, and `Timestamp.to_unix_seconds`.
- **RFC 3164 (`Month`, `BsdTimestamp`):** `Mmm dd hh:mm:ss` with RFC 3164 space-padded single-digit days (`Feb  5 17:32:18`), optional lenient zero-padded/single-space parsing, and `BsdTimestamp.with_year(year, offset)` promotion to `Timestamp`.

### Structured Data & IANA Elements (`src/sd.blood`)

- `StructuredData`, `SdElement`, `SdParam`, `validate_sd_name`, `is_valid_enterprise_id`, `escape_param_value`, `escape_param_value_into`, and `unescape_param_value`.
- Implements RFC 5424 §6.3 escaping (`\"`, `\\`, `\]`), verbatim preservation of invalid escape sequences (§6.3.3), strict rejection of unescaped `]` and duplicate `SD-ID`s (§6.3.2), and order-preserving multi-value parameter lookups (`param_view`, `param_values`).
- Typed RFC 5424 §7 IANA elements with encode/decode helpers:
  - `TimeQuality` + `SyncStatus` (`Unsynced` / `Synced { accuracy_us }`, making RFC 5424 §7.1.3's forbidden `isSynced="0"` + `syncAccuracy` state unrepresentable), `sd_time_quality`
  - `Origin` (`ips`, `enterprise_id`, `software`, `sw_version`), `sd_origin`
  - `Meta` (`sequence_id`, `sys_up_time`, `language`), `sd_meta`

### RFC 5424, RFC 3164 & Unified Auto-Detect Codec (`src/rfc5424.blood`, `src/rfc3164.blood`, `src/lib.blood`)

- **Unified API:** `Message` (`.Rfc5424(Rfc5424Message)` / `.Rfc3164(Rfc3164Message)`), `parse`, `parse_with`, `parse_bytes`, `parse_bytes_with`, `format`, `format_with`, `format_bytes`, `format_bytes_with`, `format_into`, plus shared borrowed accessors (`priority`, `facility`, `severity`, `hostname_view`, `app_name_view`, `proc_id_view`, `msg_id_view`, `text_view`, `sd_elements_view`, `sd_param_view`).
- **RFC 5424:** `Rfc5424Message`, `MsgPayload` (`.None`, `.Utf8 { text, bom }`, `.Bytes(Vec<u8>)` for raw `MSG-ANY`), `parse_rfc5424*`, `format_rfc5424*`, `Rfc5424Message.to_rfc3164`, and strict field-length / `PRINTUSASCII` / `NILVALUE` validation.
- **RFC 3164:** `Rfc3164Message`, `parse_rfc3164*`, `format_rfc3164*`, `Rfc3164Message.to_rfc5424`, `tag` / `tag[proc_id]:` parsing, RFC 3164 §4.3.3 missing-PRI fallback (`<13>`), optional missing-header / `/dev/log` mode, and UTF-8-boundary-safe `FormatOptions { max_len, truncate }` truncation.
- **Options:** `ParseOptions.strict()` / `ParseOptions.lenient()` and `FormatOptions.default()` / `FormatOptions.rfc3164_bounded()`.

### RFC 6587 Sans-I/O Stream Framing (`src/framing.blood`)

- `FramingMode` (`.OctetCounting`, `.NonTransparent(Trailer)`, `.Auto(Trailer)`), `Trailer` (`.Lf`, `.CrLf`, `.Nul`), `FramingOptions`.
- Encoders: `encode_octet_counted`, `encode_octet_counted_into`, `encode_non_transparent`, `encode_non_transparent_into` (with frame-injection guards), `encode_message_frame`, `encode_message_frame_into`.
- Streaming decoder: `FrameDecoder` (`feed`, `next_frame`, `next_message`, `finish_frame`, `finish_message`, `pending_len`, `is_empty`, `clear`) with eager `max_frame_len` and `u64` length-overflow enforcement before buffering full payloads.

### Typed Errors (`src/error.blood`)

- `syslog.Error` (`Truncated`, `UnexpectedSyntax`, `InvalidPriority`, `InvalidVersion`, `InvalidTimestamp`, `InvalidField`, `InvalidStructuredData`, `InvalidUtf8`, `MessageTooLong`, `InvalidFrame`, `TrailingBytes`) with `Error.offset()`.

## Architecture & Capabilities

- **Sans-I/O, zero capabilities:** The `syslog` package performs no network, clock, environment, or filesystem I/O. Transport layers (UDP, TCP, TLS, Unix sockets, files) feed raw byte slices and consume formatted bytes.
- **Zero `unsafe`, zero FFI, zero runtime dependencies:** Everything is pure Blood (`std` only at runtime; `verify` is `test_deps` only).
- **Zero-rollback buffer writes:** `format_rfc5424_into` and `format_rfc3164_into` use `errdefer out.truncate(start_len)` so callers reusing a `std.bytes.Bytes` buffer never see partial output after a failure.

| Workspace Member | Package Name | `caps` | `test_caps` |
|---|---|---|---|
| `.` (`src/`) | `syslog` | `[]` | `[]` |
| `examples` | `blood-syslog-examples` | `[.Stdio]` | `[.Stdio]` |

## Testing

Run the full verification suite from the repository root:

```sh
blood check
blood lint
BLOOD_NO_VERDICT_CACHE=1 blood test
blood run syslog_examples.main
blood build syslog_examples.main -o ./blood-syslog-examples
```

Coverage across 46 tests:
- **PRI, Facility & Severity (`src/pri_tests.blood`):** exhaustive round-trip of all 192 PRI values (`0..=191`), all facility/severity names and aliases, leading-zero and syntax rejection.
- **Timestamps (`src/timestamp_tests.blood`):** RFC 5424 §6.2.3.1 examples, fractional precisions `0..=6`, `Z` / `-00:00` / `+00:00` / `±HH:MM`, Gregorian leap years, leap-second rejection, Unix epoch arithmetic, and RFC 3164 §4.1.2 space-padded day vectors.
- **Structured Data (`src/sd_tests.blood`):** RFC 5424 §6.3.5 valid/invalid examples, §6.3.3 escaping and invalid-escape verbatim retention, duplicate `SD-ID` rejection, `SD-NAME` bounds, PEN validation, and §7 `timeQuality` / `origin` / `meta` round-trips.
- **RFC 5424 & RFC 3164 (`src/rfc5424_tests.blood`, `src/rfc3164_tests.blood`, `src/codec_tests.blood`):** all RFC 5424 §6.5 examples (including UTF-8 BOM), `MSG-ANY` non-UTF-8 preservation, header field bounds, RFC 3164 §5.4 examples, §4.3.3 `<13>` fallback, `/dev/log` omitted hostname, UTF-8-safe truncation, format auto-detection, and RFC 5424 ↔ RFC 3164 conversion.
- **RFC 6587 Framing (`src/framing_tests.blood`):** octet counting, 1-byte chunking, LF/CRLF/NUL non-transparent framing, frame-injection rejection, eager `max_frame_len` and overflow rejection, EOF flushing, and `.Auto` mixed streams.
- **Property, Fuzz & Model Verification (`src/verify_tests.blood`):** `pkg/verify` property round-trips (timestamps, SD escaping, RFC 5424, RFC 3164, mixed chunked RFC 6587 streams), arbitrary-byte no-panic fuzzing across all parsers and decoders, and exhaustive `verify.Model` state-space exploration of `FrameDecoder` invariants.
- **Examples (`examples/src/main_tests.blood`):** end-to-end execution checks for all README/example demos.

## License

MIT — see [LICENSE](LICENSE).
