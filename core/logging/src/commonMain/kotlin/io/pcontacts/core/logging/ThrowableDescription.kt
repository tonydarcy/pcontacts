// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: 2026 pcontacts contributors

package io.pcontacts.core.logging

/**
 * Platform rendering of one throwable as `class@frames` for [Redactor.redactThrowable].
 * Implementations emit class and code-frame names only — never the message.
 */
internal expect fun describeThrowable(t: Throwable): String
