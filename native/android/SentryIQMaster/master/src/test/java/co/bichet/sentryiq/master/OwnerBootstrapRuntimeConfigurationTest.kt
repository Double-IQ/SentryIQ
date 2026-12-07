package co.bichet.sentryiq.master

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec

class OwnerBootstrapRuntimeConfigurationTest {
    private fun signer(
        keyId: String = "registry-root-1",
        role: String = "registry-anchor",
        algorithm: String = "ES256",
        curve: String = "secp256r1"
    ): RegistryAnchorSignerKey {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec(curve))
        return RegistryAnchorSignerKey(
            keyId,
            role,
            algorithm,
            generator.generateKeyPair().public.encoded
        )
    }

    private val teePolicy: (List<java.security.cert.Certificate>, List<java.security.cert.Certificate>, ByteArray) -> Boolean =
        { _, _, _ -> true }

    private fun continuitySigner(): OwnerContinuityResponseSignerKey {
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp256r1"))
        return OwnerContinuityResponseSignerKey("continuity-response-1", generator.generateKeyPair().public.encoded)
    }

    @Test fun acceptsExplicitOwnerAndValidP256RegistryPin() {
        val configuration = OwnerBootstrapRuntimeConfiguration.fromProvisioned(
            "owner-production-identifier",
            listOf(signer()),
            listOf(continuitySigner()),
            teePolicy
        )
        assertEquals("owner-production-identifier", configuration.expectedOwnerId)
    }

    @Test fun rejectsMissingOwnerIdentifier() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapRuntimeConfiguration.fromProvisioned("", listOf(signer()), listOf(continuitySigner()), teePolicy)
        }
    }

    @Test fun rejectsMissingRegistrySignerPins() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapRuntimeConfiguration.fromProvisioned("owner-1", emptyList(), listOf(continuitySigner()), teePolicy)
        }
    }

    @Test fun rejectsMissingContinuityResponseSignerPins() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapRuntimeConfiguration.fromProvisioned("owner-1", listOf(signer()), emptyList(), teePolicy)
        }
    }

    @Test fun rejectsDuplicateOrNonP256ContinuityResponseSignerPins() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapRuntimeConfiguration.fromProvisioned(
                "owner-1",
                listOf(signer()),
                listOf(continuitySigner(), continuitySigner()),
                teePolicy
            )
        }
        val generator = KeyPairGenerator.getInstance("EC")
        generator.initialize(ECGenParameterSpec("secp384r1"))
        val nonP256 = OwnerContinuityResponseSignerKey(
            "continuity-response-p384",
            generator.generateKeyPair().public.encoded
        )
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapRuntimeConfiguration.fromProvisioned(
                "owner-1",
                listOf(signer()),
                listOf(nonP256),
                teePolicy
            )
        }
    }

    @Test fun rejectsDuplicateRegistrySignerIds() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapRuntimeConfiguration.fromProvisioned(
                "owner-1",
                listOf(signer(), signer()),
                listOf(continuitySigner()),
                teePolicy
            )
        }
    }

    @Test fun rejectsWrongSignerRoleOrAlgorithm() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapRuntimeConfiguration.fromProvisioned(
                "owner-1",
                listOf(signer(role = "release-authorisation")),
                listOf(continuitySigner()),
                teePolicy
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapRuntimeConfiguration.fromProvisioned(
                "owner-1",
                listOf(signer(algorithm = "ES384")),
                listOf(continuitySigner()),
                teePolicy
            )
        }
    }

    @Test fun rejectsMalformedAndNonP256PublicKeys() {
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapRuntimeConfiguration.fromProvisioned(
                "owner-1",
                listOf(RegistryAnchorSignerKey("registry-root-1", "registry-anchor", "ES256", byteArrayOf(1, 2, 3))),
                listOf(continuitySigner()),
                teePolicy
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            OwnerBootstrapRuntimeConfiguration.fromProvisioned(
                "owner-1",
                listOf(signer(curve = "secp384r1")),
                listOf(continuitySigner()),
                teePolicy
            )
        }
    }
}
