# Tervia Connect
Lightweight open-source remote desktop in Rust.

Run: `tervia-connect [ip:port] [--view-only]`, then open the printed address.


Non-loopback addresses use HTTPS with a self-signed certificate: compare the printed fingerprint in the browser warning.
Files in `Downloads/TerviaShare` can be downloaded by a connected viewer.

Run `tervia-connect --doctor` to find setup problems. Events are logged in `~/.tervia/log.txt`.
