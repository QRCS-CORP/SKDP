# SKDP native API reference

The public evaluation edition provides the three native wire profiles documented in the [repository README](../../README.md).

| Interface | Reference |
|---|---|
| Protocol and credential types | [skdp.h](../SKDP/skdp.h) |
| Client | [skdpclient.h](../SKDP/skdpclient.h) |
| Server | [skdpserver.h](../SKDP/skdpserver.h) |
| Common configuration | [skdpcommon.h](../SKDP/skdpcommon.h) |
| Platform services | [skdpplatform.h](../SKDP/skdpplatform.h) |
| Protocol overview | [doxymain.h](../SKDP/doxymain.h) |
| Regression testing | [Test guide](../Tests/README.md) |

From the repository root, run:

```sh
cd Source
doxygen Doxyfile
```

Open `build/doxygen/html/index.html` relative to the repository root. Generated HTML is a build artifact.
