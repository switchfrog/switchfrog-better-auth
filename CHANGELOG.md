# Changelog

## Unreleased

- Support Switchfrog SDK v2 through `authClient.switchfrog.attach(Switchfrog)`. The returned function detaches the adapter.
- Verify identity directly through `POST /v2/identify` and request server confirmation of the browser Session token once when the server indicates that retry is possible.
- Require Better Auth 1.7.17 or later in 1.x and Node 22.14 or later.
- This adapter requires the v2 Browser SDK. Existing SDK v1 installations should keep their current adapter until they migrate. [Migration guide](https://docs.switchfrog.com/guides/migrate-sdk-v2)
