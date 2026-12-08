// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

package io.pcontacts.core.logging

// Kotlin/Native stack frames are raw symbolized strings, not structured
// class/method/line elements; until frame filtering is needed on iOS, only
// the class name is emitted.
internal actual fun describeThrowable(t: Throwable): String =
    (t::class.qualifiedName ?: "<anonymous>") + "@<no-frame>"
