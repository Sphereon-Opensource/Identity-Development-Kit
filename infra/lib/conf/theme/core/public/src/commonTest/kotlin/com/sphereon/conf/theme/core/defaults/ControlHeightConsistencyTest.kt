package com.sphereon.conf.theme.core.defaults

import com.sphereon.conf.theme.core.model.ThemeDefinition
import com.sphereon.conf.theme.core.token.TokenFlattener
import com.sphereon.conf.theme.core.token.TokenReferenceResolver
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.fail

/**
 * Text fields, selects and buttons sit side by side in forms and toolbars, so they must share one
 * height. The input minimum used to be 56 while the button was 42, which made every text
 * field visibly taller than the select and button next to it.
 */
class ControlHeightConsistencyTest {
    private val baselines: List<Pair<String, ThemeDefinition>> =
        listOf(
            "light" to SystemDefaults.baseline,
            "dark" to SystemDefaults.baselineDark,
            "high-contrast light" to SystemDefaults.baselineHighContrastLight,
            "high-contrast dark" to SystemDefaults.baselineHighContrastDark,
        )

    private fun resolved(definition: ThemeDefinition): Map<String, String> =
        TokenReferenceResolver.resolve(TokenFlattener.merge(listOf(definition)))

    private fun token(
        tokens: Map<String, String>,
        themeName: String,
        key: String,
    ): String = tokens[key] ?: fail("$themeName has no $key")

    @Test
    fun inputAndButtonShareOneHeight() {
        for ((themeName, definition) in baselines) {
            val tokens = resolved(definition)
            val buttonHeight = token(tokens, themeName, "comp.button.primary.height")
            assertEquals(buttonHeight, token(tokens, themeName, "comp.input.minHeight"), "$themeName input minimum height")
        }
    }

    @Test
    fun formInputPaddingFitsTheSharedHeight() {
        for ((themeName, definition) in baselines) {
            val tokens = resolved(definition)
            val expected = "${token(tokens, themeName, "spacing.2")} ${token(tokens, themeName, "spacing.3_5")}"
            assertEquals(expected, token(tokens, themeName, "comp.forminput.padding"), "$themeName form input padding")
        }
    }

    @Test
    fun buttonSizesExistInEveryBaselineWithTheirCurrentValues() {
        val expected =
            mapOf(
                "comp.button.size.sm.height" to "34dp",
                "comp.button.size.sm.fontSize" to "0.8125rem",
                "comp.button.size.sm.paddingY" to "8px",
                "comp.button.size.lg.fontSize" to "1.125rem",
                "comp.button.size.lg.paddingY" to "10.8dp",
                "comp.button.size.lg.paddingX" to "21.6dp",
                "comp.button.size.md.fontSize" to "1rem",
            )
        for ((themeName, definition) in baselines) {
            val tokens = resolved(definition)
            for ((key, value) in expected) {
                assertEquals(value, token(tokens, themeName, key), "$themeName $key")
            }
        }
    }

    @Test
    fun mediumAndLargeButtonsKeepThePrimaryButtonHeight() {
        for ((themeName, definition) in baselines) {
            val tokens = resolved(definition)
            val buttonHeight = token(tokens, themeName, "comp.button.primary.height")
            assertEquals(buttonHeight, token(tokens, themeName, "comp.button.size.md.height"), "$themeName medium button height")
            assertEquals(buttonHeight, token(tokens, themeName, "comp.button.size.lg.height"), "$themeName large button height")
        }
    }
}
