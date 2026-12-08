// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

package io.pcontacts.core.logging

private const val MAX_FRAMES = 6

internal actual fun describeThrowable(t: Throwable): String = t.javaClass.name + "@" + projectFrames(t)

private fun projectFrames(t: Throwable): String {
    val stack = t.stackTrace
    if (stack.isEmpty()) return "<no-frame>"
    // The real throw site — the first frame that isn't pure JDK/stdlib
    // plumbing (e.g. reflection). This is what pins a *library* bug
    // (an ez-vcard/BouncyCastle frame); filtering to io.pcontacts alone
    // would hide it. Frame class/method names are never sensitive.
    val throwSite = stack.firstOrNull {
        !it.className.startsWith("java.") &&
            !it.className.startsWith("jdk.") &&
            !it.className.startsWith("kotlin.")
    } ?: stack.first()
    val picked = LinkedHashSet<StackTraceElement>()
    picked.add(throwSite)
    for (frame in stack) {
        if (picked.size >= MAX_FRAMES) break
        if (frame.className.startsWith("io.pcontacts.")) picked.add(frame)
    }
    return picked.joinToString(" <- ") { "${it.className}#${it.methodName}:${it.lineNumber}" }
}
