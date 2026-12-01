package com.blebridge.android.ui

import android.os.Bundle
import android.view.Gravity
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import com.blebridge.android.R

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val statusView = TextView(this).apply {
            text = getString(R.string.bridge_status_idle)
            gravity = Gravity.CENTER
            textSize = 18f
        }
        setContentView(statusView)
    }
}