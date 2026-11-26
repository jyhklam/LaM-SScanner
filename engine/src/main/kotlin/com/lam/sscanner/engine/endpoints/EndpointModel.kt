package com.lam.sscanner.engine.endpoints

import com.lam.sscanner.engine.report.Origin

enum class EndpointKind { URL, DOMAIN, IP, WEBHOOK }

data class Endpoint(val value: String, val host: String?, val kind: EndpointKind, val origin: Origin)

data class EndpointSet(val firstParty: List<Endpoint>, val thirdParty: List<Endpoint>) {
    val all: List<Endpoint> get() = firstParty + thirdParty
}
