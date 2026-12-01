package com.blebridge.android.shell;

import android.os.ParcelFileDescriptor;

/**
 * Clean offline AIDL binder contract between the Android bridge app and the ADB shell-UID
 * audio helper process. Exposes only local PCM pipe management and telephony audio routing.
 */
interface IShellAudioBridge {
    String open(
        int sampleRate,
        String method,
        int dumpSec,
        in ParcelFileDescriptor downWrite,
        in ParcelFileDescriptor upRead,
        String token
    );

    void close();

    void exit();

    int version();

    String probe();

    String callState();

    String callEnd();

    String tryInCallMode(boolean enable);

    String recoverDownlink();

    String recapture();

    String grantSelf(String permission);
}
