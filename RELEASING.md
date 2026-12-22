# Release builds

The Build and release workflow uses the shared
[libpurple build actions](https://github.com/EionRobb/libpurple-build-actions),
pinned to a commit. It builds Linux x86_64 and Windows x86 packages for pull
requests, pushes to `master`, and manual workflow runs. Download the packages
from the workflow run's artifacts.

Push a version tag such as `v0.9.1` to build both packages and publish a GitHub
release with generated notes and SHA-256 checksums. The release job runs only
after both builds succeed. PRs and manual runs never publish releases.

The Windows build uses the shared Pidgin 2.14.1 SDK and GLib 2.28.8. It builds
protobuf-c 1.5.0 from a checksum-pinned source archive and links its runtime
statically, so the resulting DLL does not need `libprotobuf-c-1.dll`. No libsoup
dependency is added. The protobuf-c license is included in the Windows ZIP.

Install the plugin DLL in Pidgin's `plugins` directory. Install the PNG files
in the corresponding `pixmaps/pidgin/protocols/16`, `22`, and `48` directories.
The Linux package requires the distribution's libpurple, GLib, and protobuf-c
runtime libraries; install the `.so` in libpurple's plugin directory.

This workflow builds the current plugin, including the merged protocol update
from PR #8. The Linux job also runs its native wire and WebSocket fixture tests.
