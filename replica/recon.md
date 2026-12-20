# Recon: web security proxy suite (clean-room)

Source: general knowledge of how intercepting-proxy testing tools work and public product documentation. No code, assets, copy or private APIs of the original are used. Out of scope: the vulnerability Scanner, the extension store, collaborator/OAST server, the original's licence/branding.

## Screens
1. Dashboard / Target: site map tree (host > path), scope include list
2. Proxy > Intercept: queue of held requests, Forward / Drop / edit raw
3. Proxy > HTTP history: table (#, method, host, path, status, length, time), filter, detail panes (request/response)
4. Repeater: tabs, raw request editor, Send, response viewer
5. Intruder: raw request with §markers§, attack type, payload set, results table
6. Decoder: input, transform chain (encode/decode/hash)
7. Comparer: two inputs, word/line diff
8. Settings: listen port, intercept on/off, CA cert download

## Flows
- Browser -> proxy -> history; intercept on holds, user forwards/edits/drops
- History item -> send to Repeater / Intruder / Comparer / Decoder
- Repeater: edit, send, inspect response
- Intruder: mark positions, load payloads, run, sort by status/length

## Data model
Flow{id, time, scheme, host, port, method, path, req_raw, resp_raw, status, length, ms}
InterceptItem{id, req_raw, state}
Scope{include[]}

## Features (must/should/could)
must: HTTP proxy, CONNECT, HTTPS interception w/ local CA, history, intercept, repeater, intruder (sniper, battering ram, pitchfork, cluster bomb), decoder, comparer, scope
should: site map, history filter, response render/hex view, match & replace rules
could: websocket history, project save/load (JSON export)
