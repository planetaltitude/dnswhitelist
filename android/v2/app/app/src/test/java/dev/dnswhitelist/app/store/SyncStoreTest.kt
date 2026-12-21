package dev.dnswhitelist.app.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * SyncStore recipient-index & unsigned 64-bit OpenPGP key-ID tests.
 *
 * Specifically pins the regression where high-bit-set 64-bit key IDs
 * (0x8000000000000000..0xFFFFFFFFFFFFFFFF, e.g. F3E2A264FA4B09AB and
 * A52388EE86CD63CC) overflowed signed String.toLongOrNull(16) and were
 * silently dropped by recipients() / removeRecipient().
 */
class SyncStoreTest {

    @get:Rule
    val tmp = TemporaryFolder()

    /** Stand-in Context whose filesDir points at a temp directory —
     *  SyncStore's recipient index only touches `context.filesDir`. */
    private fun fakeContext(): android.content.Context {
        val dir = tmp.newFolder("files")
        return object : android.content.ContextWrapper(null) {
            override fun getFilesDir(): File = dir
        }
    }

    @Test
    fun highBitKeyIds_roundTripThroughAddListRemove() {
        val ctx = fakeContext()
        // Both real-world high-bit-set OpenPGP key IDs (top bit = 1):
        val jijiId = "F3E2A264FA4B09AB".toULong(16).toLong()
        val tomboId = "A52388EE86CD63CC".toULong(16).toLong()
        val lowId = 0x0123456789ABCDEFL

        assertTrue(SyncStore.addRecipient(ctx, SyncStore.Recipient(
            serial = 33315415, keyId = jijiId,
            fingerprint = "64DB4034614534459C3B96E8F3E2A264FA4B09AB")))
        assertTrue(SyncStore.addRecipient(ctx, SyncStore.Recipient(
            serial = 26332685, keyId = tomboId,
            fingerprint = "FEDA5057F5B6B6E40C434CA9A52388EE86CD63CC")))
        assertTrue(SyncStore.addRecipient(ctx, SyncStore.Recipient(
            serial = 0, keyId = lowId,
            fingerprint = "00112233445566778899AABB0123456789ABCDEF")))

        // Duplicate refusal works for high-bit IDs too
        assertFalse(SyncStore.addRecipient(ctx, SyncStore.Recipient(
            serial = 33315415, keyId = jijiId,
            fingerprint = "64DB4034614534459C3B96E8F3E2A264FA4B09AB")))

        val listed = SyncStore.recipients(ctx)
        assertEquals(3, listed.size)
        assertEquals(listOf(jijiId, tomboId, lowId), listed.map { it.keyId })

        // Armored file names match unsigned 16-hex-digit format
        SyncStore.armoredKeyFile(ctx, jijiId).writeText("dummy-jiji")
        SyncStore.armoredKeyFile(ctx, tomboId).writeText("dummy-tombo")
        assertTrue(SyncStore.armoredKeyFile(ctx, jijiId).name == "recipient-f3e2a264fa4b09ab.asc")
        assertTrue(SyncStore.armoredKeyFile(ctx, tomboId).name == "recipient-a52388ee86cd63cc.asc")

        // Removing a high-bit ID removes ONLY that entry + its armored file
        SyncStore.removeRecipient(ctx, jijiId)
        assertFalse(SyncStore.armoredKeyFile(ctx, jijiId).exists())
        assertTrue(SyncStore.armoredKeyFile(ctx, tomboId).exists())
        val after = SyncStore.recipients(ctx)
        assertEquals(listOf(tomboId, lowId), after.map { it.keyId })

        // Removing the remaining recipients leaves empty list
        SyncStore.removeRecipient(ctx, tomboId)
        SyncStore.removeRecipient(ctx, lowId)
        assertTrue(SyncStore.recipients(ctx).isEmpty())
    }

    @Test
    fun corruptAndMissingIndexLines_areSkippedCleanly() {
        val ctx = fakeContext()
        assertTrue(SyncStore.recipients(ctx).isEmpty())
        val syncDir = File(ctx.filesDir, "sync").apply { mkdirs() }
        File(syncDir, "recipients.idx").writeText(
            "badline\nnothex\t1\tABC\nffffffffffffffff\t42\tDEADBEEF\n")
        val list = SyncStore.recipients(ctx)
        assertEquals(1, list.size)
        assertEquals(-1L, list[0].keyId)
        assertEquals(42, list[0].serial)
    }
}
