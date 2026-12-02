package com.flutter_patcher.flutter_patcher

import android.app.ActivityManager
import android.content.Context
import android.os.Build
import android.os.Process
import java.io.FileInputStream
import java.util.zip.ZipFile
import org.json.JSONObject

/**
 * The host policy `build` packed into the installed APK, not a mutable Dart
 * config or a patched asset overlay: which build this is and the patch key
 * it trusts, if any ([fptcKey] null: patch files are not signed).
 */
internal class HostTrustConfig internal constructor(val scope: Map<String, String>,
    val fptcKey: ByteArray?, val url: String? = null,
    val supportedAbis: Set<String> = setOf(scope.getValue("abi")),
    val runtimeAbi: String? = scope.getValue("abi").takeIf { it != "android" }) {
    val strategy: String get() = scope.getValue("strategy")
    val fingerprint: String get() = scope.getValue("fingerprint")

    companion object {
        const val ASSET = "assets/flutter_patcher/host-trust.json"
        val scopeKeys = setOf("application_id", "channel", "flavor", "version_code", "abi", "fingerprint", "strategy")
        private val policyKeys = scopeKeys - "fingerprint" + setOf("schema", "fptc_key")

        fun load(context: Context): HostTrustConfig? = ZipFile(context.applicationInfo.sourceDir).use { apk ->
            val entry = apk.getEntry(ASSET) ?: return@use null
            // Keep compatibility with API 24+; supported ABIs come from the signed host asset.
            check(Build.VERSION.SDK_INT >= 24) { "Patchable host requires Android API 24+" }
            require(entry.size in 1..24000) { "Host policy size" }
            val host = parse(CandidateStore.readBounded(apk.getInputStream(entry), 24000, "Host policy")
                .toString(Charsets.UTF_8))
            val runtimeAbi = processAbi()
            require(host.scope["application_id"] == context.packageName &&
                host.scope["version_code"] == PatcherConfig.currentVersionCode(context).toString() &&
                runtimeAbi != null && runtimeAbi in host.supportedAbis) { "Host policy target" }
            HostTrustConfig(host.scope, host.fptcKey, host.url, host.supportedAbis, runtimeAbi)
        }

        /** The packed host trust [text]: policy schema 2, its digest, fingerprint and optional url. */
        fun parse(text: String): HostTrustConfig {
            val wrapper = JSONObject(text)
            val policyText = wrapper.getString("policy")
            val json = JSONObject(policyText)
            val policy = json.keys().asSequence().associateWith { key ->
                json.get(key).also { require(it is String) { "Host policy strings" } } as String
            }
            require(policyText == canonical(policy)) { "Host policy canonical form" }
            require(policy.keys == policyKeys && policy["schema"] == "2") { "Host policy fields" }
            require(PatchEnvelope.digest(policyText.toByteArray(Charsets.UTF_8)) == wrapper.getString("policy_sha256")) {
                "Host policy hash"
            }
            val scope = scopeKeys.associateWith { if (it == "fingerprint") wrapper.getString(it) else policy.getValue(it) }
            fun matches(key: String, pattern: String) = Regex(pattern).matches(scope.getValue(key))
            require(matches("fingerprint", "[0-9a-f]{64}")) { "Fingerprint" }
            require(matches("application_id", "[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+")) { "Application" }
            require(matches("channel", "[A-Za-z0-9_]{1,64}") && matches("flavor", "[A-Za-z0-9_]{1,64}")) { "Channel/flavor" }
            require(matches("version_code", "[1-9][0-9]{0,9}") &&
                scope.getValue("version_code").toLong() <= 2100000000) { "Version code" }
            require(scope["abi"] in setOf("android", "arm64-v8a", "armeabi-v7a") &&
                scope["strategy"] in setOf("bytecode", "so")) { "ABI/strategy" }
            val supportedAbis = if (wrapper.has("supported_abis")) {
                val values = wrapper.getJSONArray("supported_abis")
                require(values.length() in 1..2) { "Supported ABIs" }
                (0 until values.length()).map { values.getString(it) }.toSet().also {
                    require(it.size == values.length() && it.all { abi -> abi in setOf("arm64-v8a", "armeabi-v7a") }) {
                        "Supported ABIs"
                    }
                }
            } else {
                setOf(scope.getValue("abi")).filter { it != "android" }.toSet()
            }
            require(supportedAbis.isNotEmpty() &&
                (scope["abi"] == "android" || scope["abi"] in supportedAbis)) { "Supported ABIs" }
            val key = policy.getValue("fptc_key").takeIf { it != "-" }?.let {
                require(Regex("[A-Za-z0-9+/]{43}=").matches(it)) { "Host key encoding" }
                decodeCanonicalKey(it).also { bytes ->
                    require(bytes.size == 32) { "Host key encoding" }
                }
            }
            // Where `build` was told devices download patches; outside the policy and its hash.
            val url = if (wrapper.has("url")) wrapper.getString("url") else null
            require(url == null || url.startsWith("https://") || url.startsWith("http://")) { "Host URL" }
            return HostTrustConfig(scope, key, url, supportedAbis)
        }

        /** ABI of this app process, which may differ from the device's first ABI. */
        private fun processAbi(): String? {
            val abi = if (Process.is64Bit()) "arm64-v8a" else "armeabi-v7a"
            return abi.takeIf { it in Build.SUPPORTED_ABIS }
        }

        private fun canonical(fields: Map<String, String>) = fields.toSortedMap().entries
            .joinToString(",", "{", "}") { "\"${it.key}\":\"${it.value}\"" }

        private fun decodeCanonicalKey(value: String): ByteArray {
            require(Regex("[A-Za-z0-9+/]{43}=").matches(value)) { "Host key encoding" }
            val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            val bytes = ByteArray(32)
            var output = 0
            for (offset in 0 until value.length step 4) {
                val a = alphabet.indexOf(value[offset])
                val b = alphabet.indexOf(value[offset + 1])
                val c = if (value[offset + 2] == '=') 0 else alphabet.indexOf(value[offset + 2])
                val d = if (value[offset + 3] == '=') 0 else alphabet.indexOf(value[offset + 3])
                require(a >= 0 && b >= 0 && c >= 0 && d >= 0) { "Host key encoding" }
                bytes[output++] = ((a shl 2) or (b shr 4)).toByte()
                if (value[offset + 2] != '=') bytes[output++] = ((b shl 4) or (c shr 2)).toByte()
                if (value[offset + 3] != '=') bytes[output++] = ((c shl 6) or d).toByte()
            }
            require(output == 32 && (alphabet.indexOf(value[42]) and 0x03) == 0) { "Host key encoding" }
            return bytes
        }

        fun requireOwner(context: Context) {
            val processName = if (Build.VERSION.SDK_INT >= 28) {
                android.app.Application.getProcessName()
            } else {
                runCatching {
                    FileInputStream("/proc/self/cmdline").use { input ->
                        val bytes = ByteArray(256)
                        val count = input.read(bytes)
                        if (count <= 0) null else bytes.copyOf(count)
                            .takeWhile { it != 0.toByte() }.toByteArray().toString(Charsets.UTF_8)
                    }
                }.getOrNull()?.takeIf { it.isNotBlank() }
                    ?: run {
                        val manager = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
                        manager?.runningAppProcesses?.firstOrNull { it.pid == Process.myPid() }?.processName
                    }
            }
            require(processName == context.packageName) {
                "Patches are managed only by the default application process"
            }
        }
    }
}
