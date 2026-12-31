# Changelog

## [0.1.21](https://github.com/null-variable/proxelo-proxy/compare/v0.1.20...v0.1.21) (2026-12-31)


### Features

* a response in place of a plugin's refusal ([1d2ef31](https://github.com/null-variable/proxelo-proxy/commit/1d2ef315566d6b2f708a65384a94152f60466636))
* connection, warmup and locality settings of upstreams ([c1a5238](https://github.com/null-variable/proxelo-proxy/commit/c1a5238348c68b6d8eee33ad29337c3ec1e08e3b))
* extend external processors, limit decoding and customize own replies ([7691927](https://github.com/null-variable/proxelo-proxy/commit/769192714f011ee2ea62d39f98a9a9d935d05ed5))
* let external processors have bodies in pieces ([4083635](https://github.com/null-variable/proxelo-proxy/commit/4083635ec83b8313399819389a0520b1f76e428b))
* log the connections of sites and stream routes ([5d3b3aa](https://github.com/null-variable/proxelo-proxy/commit/5d3b3aaf4cb452badd7053b72a21bd9ad057c27c))
* serve Istio ServiceEntries on mesh waypoints ([8f56fa5](https://github.com/null-variable/proxelo-proxy/commit/8f56fa50c2f679eadefff09f65ee91f1a36fcd61))
* serve pods behind a mesh waypoint ([57b5ae2](https://github.com/null-variable/proxelo-proxy/commit/57b5ae2cede5d7f99c0d0f15db7955b09c768857))
* share metadata with external processors ([5c55746](https://github.com/null-variable/proxelo-proxy/commit/5c557463d77d70c0f5fbdf316f8fdac4759d90b7))
* write Istio's standard metrics on mesh waypoints ([3329de9](https://github.com/null-variable/proxelo-proxy/commit/3329de9f866a5090f15bc747fa6189ae40346603))


### Bug Fixes

* let a failed forward auth check have its own status ([0a4e3bc](https://github.com/null-variable/proxelo-proxy/commit/0a4e3bc79749f6fe234e6464f33a8a7e10234a29))
* metrics and readiness with a query in the path ([fcda9bb](https://github.com/null-variable/proxelo-proxy/commit/fcda9bb6564f8fcfd2a21c6066aeb9a82c39cae4))
* tell ext_authz and Wasm plugins the proxied destination ([025c70a](https://github.com/null-variable/proxelo-proxy/commit/025c70afdf83b9307691f62b19888a1d2e316261))

## [0.1.20](https://github.com/null-variable/proxelo-proxy/compare/v0.1.19...v0.1.20) (2026-12-30)


### Features

* a fixed latency and a status for adaptive concurrency ([31a70f5](https://github.com/null-variable/proxelo-proxy/commit/31a70f5b4d8a5d62d023f485e154b200e935fb36))
* byte rates shared by requests ([25dea55](https://github.com/null-variable/proxelo-proxy/commit/25dea55cab347f25251544df7fbb3f7d3c19597c))
* chunked requests with a Content-Length ([ed2e3e6](https://github.com/null-variable/proxelo-proxy/commit/ed2e3e626f3cc29e154a8013363928b5c42ff81a))
* clients from X-Forwarded-For by Envoy's rules ([ec71a5e](https://github.com/null-variable/proxelo-proxy/commit/ec71a5e6369f6710d4de62ddb21735592701defd))
* decode request and response bodies ([f0ecc15](https://github.com/null-variable/proxelo-proxy/commit/f0ecc15a43f9985dacd53254c714e2d99964855b))
* drop or replace X-Forwarded-Client-Cert ([7875ce0](https://github.com/null-variable/proxelo-proxy/commit/7875ce008d66457dbf01f900f768607bd4e76e26))
* early header changes of requests ([eb50be2](https://github.com/null-variable/proxelo-proxy/commit/eb50be20447e15eb6f381bc2d4ac4d2d90bb7355))
* Envoy external processing services ([41970a0](https://github.com/null-variable/proxelo-proxy/commit/41970a032a513ecf1672bb6dc18728c0b525a49c))
* expressions of access logs, attributes of spans ([760e05f](https://github.com/null-variable/proxelo-proxy/commit/760e05fadcae3d2483e87c308a98ef48d097ccc2))
* give requests an X-Request-Id ([7c8ebab](https://github.com/null-variable/proxelo-proxy/commit/7c8ebaba576f49ce230666b1ba88fad2708c2b56))
* gRPC calls over HTTP/1.x answered in one piece ([e2764de](https://github.com/null-variable/proxelo-proxy/commit/e2764de252c86520b97b0b5cb28485274da3a0cc))
* headers sent by presence, literal dollars in templates ([a8383a8](https://github.com/null-variable/proxelo-proxy/commit/a8383a8923119e326482a9deb71d84d9def3a83c))
* host rules and request timeouts ([9a90c2e](https://github.com/null-variable/proxelo-proxy/commit/9a90c2e4d778a0c45ac2e6dce5956650b92130b3))
* JWT rules of several issuers ([5786bbd](https://github.com/null-variable/proxelo-proxy/commit/5786bbd11dec53536451119ebcd462e1a5a29f3e))
* let plugins change :path, and answer without a body ([4afd44b](https://github.com/null-variable/proxelo-proxy/commit/4afd44b2367bcb204a3dd30f8d4d6b92a38f39ca))
* let the plugins of a request share metadata ([dd2cf59](https://github.com/null-variable/proxelo-proxy/commit/dd2cf5975beda846c8e6ea96450bfc1a8e84ecdc))
* limits on whole connections ([ba7a824](https://github.com/null-variable/proxelo-proxy/commit/ba7a82416258e1d973cee524ae862de025e24baa))
* local replies of a site ([4282285](https://github.com/null-variable/proxelo-proxy/commit/428228524582df74fa757ce34d6ea42058cb01b2))
* normalize the request target ([e7c7987](https://github.com/null-variable/proxelo-proxy/commit/e7c7987b761cb169935a900c88ab2a0a2c78db94))
* options of the gRPC-JSON transcoder ([254dcbc](https://github.com/null-variable/proxelo-proxy/commit/254dcbc6bdfe7011a762e7f56288560015152be8))
* plugins may set the reason phrase ([1e18830](https://github.com/null-variable/proxelo-proxy/commit/1e18830d9d432c13b3cbda4b6ed7e3345cc47956))
* plugins see the trailers of a response ([b419a96](https://github.com/null-variable/proxelo-proxy/commit/b419a96250a2942d87f842e83c2fdd481c1fe24b))
* Proxy-Status header of failed requests ([1cbfbc0](https://github.com/null-variable/proxelo-proxy/commit/1cbfbc0986c8ebfb0560d44be70e353793e895db))
* proxy-wasm plugins on TCP streams ([4148cfa](https://github.com/null-variable/proxelo-proxy/commit/4148cfa75ccedb4670f3e12381d86671d4df5f6a))
* rates and authorizations of whole connections ([baf1130](https://github.com/null-variable/proxelo-proxy/commit/baf1130d466bb4ab1b0d30de0232992eb2c9bcb2))
* redirect or reject escaped slashes ([a9f0d05](https://github.com/null-variable/proxelo-proxy/commit/a9f0d05c73fc311da835b74c1e468626c8ab6f2d))
* request heads by site, any token as a header name ([502355d](https://github.com/null-variable/proxelo-proxy/commit/502355dc228d0e0fe1fdbe777296e18440738f74))
* scheme of requests by listener or site ([b3d6398](https://github.com/null-variable/proxelo-proxy/commit/b3d63984882b0bd8b459f768c62b87c8946165e3))
* shared bandwidth and direct responses of stream routes ([fafd1f6](https://github.com/null-variable/proxelo-proxy/commit/fafd1f6e98ed9cdf7e54a871e8f5b51520392004))
* sites by PROXY protocol destination, for Istio ambient waypoints ([3ec44ae](https://github.com/null-variable/proxelo-proxy/commit/3ec44aefa8a6bf8b0810d9f2b021685ba03358cd))
* streams by PROXY destination, authorization of stream sessions ([8158352](https://github.com/null-variable/proxelo-proxy/commit/8158352fa720a1cc279b2fafb60ecb350e182f54))
* support the remaining connection manager settings ([d3e66b2](https://github.com/null-variable/proxelo-proxy/commit/d3e66b28453998df7eb000edaeedd49c51e80b5f))
* the proxy's environment variables for plugins ([04c9f43](https://github.com/null-variable/proxelo-proxy/commit/04c9f4389f2b145ae928f6423bac7ded29b71cf7))
* turn requests away while too few succeed ([473dd18](https://github.com/null-variable/proxelo-proxy/commit/473dd18e4db37cece659dcb8584579f2671f7c0a))
* wasm plugins by phase, with a root ID and environment ([7eb342e](https://github.com/null-variable/proxelo-proxy/commit/7eb342e8b0d6f7a7629aaf54d3081ec1d7eb545e))
* wasm plugins call upstreams over HTTP ([43300a3](https://github.com/null-variable/proxelo-proxy/commit/43300a3659b8f9a42eaeecc9ee85baee138c7650))
* wasm plugins read and change bodies ([07d6427](https://github.com/null-variable/proxelo-proxy/commit/07d6427a6e8ff0e6ce29360017d5ed887afec45b))


### Bug Fixes

* do not send a POST again when a kept connection closes ([32dcc8d](https://github.com/null-variable/proxelo-proxy/commit/32dcc8d03b22f06edf3f759fa5826ddd3b4b0dd0))
* end idle and old HTTP/2 connections ([b76a443](https://github.com/null-variable/proxelo-proxy/commit/b76a4438faf07ccbfb88707c99866db54886927a))
* join repeated headers in $http_ variables ([d3bab4c](https://github.com/null-variable/proxelo-proxy/commit/d3bab4cc3421537e5806462525cf1705b2336f6b))
* pass on an answer that came before the request body was read ([8e74bad](https://github.com/null-variable/proxelo-proxy/commit/8e74bad190c6394ad873f5e19741e32e4cd3954e))
* run plugins on responses in reverse ([c075d94](https://github.com/null-variable/proxelo-proxy/commit/c075d94a41fcdd1fb40e4e26364b1681157b66ab))
* update HTTP/3 dependencies together and record auth requests before replying ([def8261](https://github.com/null-variable/proxelo-proxy/commit/def82614cf408fcb2b5f1b0d285030a0d2ffe009))
* wasm modules built with Go start ([0a37d8d](https://github.com/null-variable/proxelo-proxy/commit/0a37d8daad5acfcc0e18f6ca1ac8d8a924bfdbe9))
