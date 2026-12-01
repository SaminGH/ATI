package com.blebridge.android

import com.blebridge.android.ui.MainActivity
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test

class SkeletonTest {
    @Test
    fun buildConfigAndPackageAreCorrect() {
        assertEquals("com.blebridge.android", BuildConfig.APPLICATION_ID)
        assertEquals("com.blebridge.android.ui.MainActivity", MainActivity::class.java.name)
    }

    @Test
    fun orgJsonWorksInJvmUnitTests() {
        val obj = JSONObject().put("t", "ping").put("ok", true)
        assertEquals("ping", obj.getString("t"))
        assertEquals(true, obj.getBoolean("ok"))
    }
}