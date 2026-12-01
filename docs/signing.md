# macOS signing and notarization

The macOS binaries are unsigned until the repository has these Actions secrets. With them, the release
workflow signs `wpware` with a Developer ID (`codesign --options runtime --timestamp`) and notarizes a zip of
it with `xcrun notarytool submit --wait`. Without them every signing step is skipped.

| Secret | What it is |
| --- | --- |
| `MACOS_CERT_P12_BASE64` | *Developer ID Application* certificate + private key (.p12), base64-encoded |
| `MACOS_CERT_PASSWORD` | Password of the .p12 |
| `KEYCHAIN_PASSWORD` | Any random string for the temporary keychain on the runner |
| `NOTARY_KEY_ID` / `NOTARY_ISSUER_ID` | App Store Connect API key ID and issuer ID |
| `NOTARY_KEY_P8_BASE64` | `AuthKey_<id>.p8`, base64-encoded |

A bare command-line binary can't be stapled; Gatekeeper looks its notarization ticket up online. Linux and
Windows builds are not affected. Check a downloaded binary with:

```sh
codesign -dv --verbose=2 wpware   # Authority=Developer ID Application: …, flags=0x10000(runtime)
spctl -a -vv -t install wpware    # source=Notarized Developer ID
```
