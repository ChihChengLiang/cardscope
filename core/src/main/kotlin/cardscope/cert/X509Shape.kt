package cardscope.cert

/**
 * Gives the elements of an X.509 certificate their names, and says which values are not personal:
 * OIDs, the version, the critical flags, the algorithm identifiers, the issuer's name, the key usage and the RSA public exponent.
 * Everything else is masked.
 */
internal class X509Shape private constructor(private val der: ByteArray) {
    /** An element named [name], whose children are made by [children] when given, else walked without names. */
    private fun element(
        n: Node,
        name: String,
        parent: String,
        depth: Int,
        clear: Boolean = false,
        encapsulated: Boolean = false,
        children: ((String, Int) -> List<Element>)? = null,
    ): Element {
        val path = if (parent.isEmpty()) name else "$parent/$name"
        val made = children?.invoke(path, depth + 1) ?: unnamed(n.children, path, depth + 1, clear, encapsulated)
        // An element with children is clear when all of it is.
        val whole = if (made.isEmpty()) clear || n.isUniversal(6) else made.all { it.clear }
        return Element(n, name, path, depth, whole, encapsulated, made)
    }

    private fun unnamed(nodes: List<Node>, parent: String, depth: Int, clear: Boolean, encapsulated: Boolean): List<Element> {
        val seen = HashMap<String, Int>()
        return nodes.map { n ->
            val type = n.typeName
            val i = seen.merge(type, 1, Int::plus)!!
            element(n, if (i == 1) type else "$type $i", parent, depth, clear, encapsulated)
        }
    }

    private fun certificate(root: Node): Element? {
        if (!root.isSequence || root.children.size != 3) return null
        val (tbs, algorithm, signature) = root.children
        if (!tbs.isSequence || !algorithm.isSequence || !signature.isUniversal(3)) return null
        val hasVersion = tbs.children.firstOrNull()?.isContext(0) == true
        val fields = tbs.children.drop(if (hasVersion) 1 else 0)
        if (fields.size < 6) return null
        val (serial, innerAlgorithm, issuer, validity, subject) = fields
        val spki = fields[5]
        val shaped = serial.isUniversal(2) && innerAlgorithm.isSequence && issuer.isSequence &&
            validity.isSequence && validity.children.size == 2 && subject.isSequence &&
            spki.isSequence && spki.children.size == 2 && spki.children[0].isSequence && spki.children[1].isUniversal(3)
        if (!shaped) return null

        return element(root, "Certificate", "", 0) { path, d ->
            listOf(
                element(tbs, "tbsCertificate", path, d) { p, depth ->
                    buildList {
                        if (hasVersion) add(element(tbs.children[0], "version", p, depth, clear = true))
                        add(element(serial, "serialNumber", p, depth))
                        add(element(innerAlgorithm, "signature", p, depth, clear = true))
                        add(name(issuer, "issuer", p, depth, clear = true))
                        add(element(validity, "validity", p, depth) { vp, vd ->
                            listOf(element(validity.children[0], "notBefore", vp, vd), element(validity.children[1], "notAfter", vp, vd))
                        })
                        add(name(subject, "subject", p, depth, clear = false))
                        add(publicKey(spki, p, depth))
                        val used = HashMap<String, Int>()
                        for (extra in fields.drop(6)) {
                            val list = extra.children.singleOrNull()
                            add(
                                if (extra.isContext(3) && list != null && list.isSequence) {
                                    element(extra, "extensions", p, depth) { ep, ed ->
                                        listOf(element(list, "list", ep, ed) { lp, ld -> list.children.map { extension(it, lp, ld, used) } })
                                    }
                                } else {
                                    element(extra, "uniqueID ${extra.typeName}", p, depth)
                                },
                            )
                        }
                    }
                },
                element(algorithm, "signatureAlgorithm", path, d, clear = true),
                element(signature, "signatureValue", path, d),
            )
        }
    }

    /** Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value }. Anything of another shape stays masked. */
    private fun name(n: Node, label: String, parent: String, depth: Int, clear: Boolean): Element {
        val shaped = n.children.all { set ->
            set.isUniversal(17) && set.children.all { it.isSequence && it.children.size == 2 && it.children[0].isUniversal(6) }
        }
        if (!shaped) return element(n, label, parent, depth)
        val seen = HashMap<String, Int>()
        return element(n, label, parent, depth, clear) { p, d ->
            n.children.map { set ->
                val first = set.children.firstOrNull()?.let { oidName(it.children[0]) } ?: "empty"
                val i = seen.merge(first, 1, Int::plus)!!
                element(set, "RDN " + if (i == 1) first else "$first $i", p, d, clear) { sp, sd ->
                    set.children.mapIndexed { j, pair ->
                        element(pair, if (j == 0) "attribute" else "attribute ${j + 1}", sp, sd, clear) { ap, ad ->
                            listOf(
                                element(pair.children[0], "type", ap, ad, clear = true),
                                element(pair.children[1], oidName(pair.children[0]), ap, ad, clear),
                            )
                        }
                    }
                }
            }
        }
    }

    private fun publicKey(spki: Node, parent: String, depth: Int): Element =
        element(spki, "subjectPublicKeyInfo", parent, depth) { p, d ->
            val (algorithm, bits) = spki.children
            val isRsa = algorithm.children.firstOrNull()?.let { it.isUniversal(6) && Oids.name(Oids.decode(it.content(der))) == "rsaEncryption" } == true
            val key = if (isRsa) encapsulated(bits, 1)?.takeIf { it.isSequence && it.children.size == 2 } else null
            listOf(
                element(algorithm, "algorithm", p, d, clear = true),
                element(bits, "subjectPublicKey", p, d) { bp, bd ->
                    if (key == null) return@element emptyList()
                    listOf(
                        element(key, "RSAPublicKey", bp, bd, encapsulated = true) { kp, kd ->
                            listOf(
                                element(key.children[0], "modulus", kp, kd, encapsulated = true),
                                element(key.children[1], "publicExponent", kp, kd, clear = true, encapsulated = true),
                            )
                        },
                    )
                },
            )
        }

    private fun extension(n: Node, parent: String, depth: Int, used: HashMap<String, Int>): Element {
        val first = n.children.firstOrNull()
        val value = n.children.lastOrNull()
        val critical = n.children.getOrNull(1).takeIf { n.children.size == 3 }
        val shaped = n.isSequence && n.children.size in 2..3 && first!!.isUniversal(6) && value!!.isUniversal(4) &&
            (critical == null || critical.isUniversal(1))
        val oid = if (shaped) Oids.decode(first.content(der)) else null
        val base = oid?.let { Oids.name(it) ?: it } ?: "extension"
        val i = used.merge(base, 1, Int::plus)!!
        val label = if (i == 1) base else "$base $i"
        if (!shaped) return element(n, label, parent, depth)
        val usage = oid == Oids.KEY_USAGE || oid == Oids.EXTENDED_KEY_USAGE
        return element(n, label, parent, depth) { p, d ->
            buildList {
                add(element(first, "extnID", p, d, clear = true))
                if (critical != null) add(element(critical, "critical", p, d, clear = true))
                add(element(value, "extnValue", p, d, clear = usage) { vp, vd ->
                    val inner = encapsulated(value, 0)
                    when {
                        inner == null -> emptyList()
                        oid == Oids.KEY_USAGE && inner.isUniversal(3) -> listOf(element(inner, "keyUsageBits", vp, vd, true, true))
                        else -> listOf(element(inner, "value", vp, vd, usage, true))
                    }
                })
            }
        }
    }

    /** The one element that fills [string]'s content after [skip] bytes, if the content is that. */
    private fun encapsulated(string: Node, skip: Int): Node? {
        val from = string.contentOffset + skip
        if (string.constructed || from >= string.end) return null
        if (skip == 1 && der[string.contentOffset] != 0.toByte()) return null
        return Asn1.readOrNull(der, from, string.end)?.takeIf { it.end == string.end && it.tagClass == 0 }
    }

    private fun oidName(n: Node): String = Oids.decode(n.content(der)).let { Oids.name(it) ?: it }

    companion object {
        fun of(der: ByteArray, root: Node): Element? = X509Shape(der).certificate(root)
    }
}
