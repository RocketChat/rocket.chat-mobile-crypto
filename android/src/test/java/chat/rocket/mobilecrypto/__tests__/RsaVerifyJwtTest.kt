package chat.rocket.mobilecrypto

import chat.rocket.mobilecrypto.algorithms.RSACrypto
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], manifest = Config.NONE)
class RsaVerifyJwtTest {
    @Test
    fun verifiesKnownAnswersAndRejectsInvalidTokens() {
        val fixture = requireNotNull(javaClass.getResourceAsStream("/rs256.json"))
        val vectors = JSONObject(fixture.bufferedReader().use { it.readText() })
        val keys = vectors.getJSONObject("keys")
        val cases = vectors.getJSONArray("cases")
        for (index in 0 until cases.length()) {
            val vector = cases.getJSONObject(index)
            val name = vector.getString("name")
            val key = keys.getString(vector.getString("key"))
            val jwt = vector.getString("jwt")
            if (vector.has("payload")) {
                assertEquals(name, vector.getString("payload"), RSACrypto.verifiedJwtPayload(key, jwt))
            } else {
                assertThrows(name, Exception::class.java) { RSACrypto.verifiedJwtPayload(key, jwt) }
            }
        }
    }
}
