package com.sphereon.conf.theme.core.defaults

import com.sphereon.conf.theme.core.token.TokenFlattener
import com.sphereon.conf.theme.core.token.TokenKeyConstants
import com.sphereon.conf.theme.core.token.TokenReferenceResolver
import kotlin.test.Test
import kotlin.test.assertEquals

class SecondaryButtonStateTest {
    @Test
    fun shouldUseTheResolvedInteractionColorsForEachThemeVariant() {
        val themes =
            listOf(
                "light" to SystemDefaults.baseline,
                "dark" to SystemDefaults.baselineDark,
                "high-contrast light" to SystemDefaults.baselineHighContrastLight,
                "high-contrast dark" to SystemDefaults.baselineHighContrastDark,
            )

        for ((variant, definition) in themes) {
            val tokens = TokenReferenceResolver.resolve(TokenFlattener.merge(listOf(definition)))
            assertEquals(
                tokens.getValue(TokenKeyConstants.COLOR_INTERACTIVE_HOVER),
                tokens.getValue(TokenKeyConstants.COMP_BUTTON_SECONDARY_BACKGROUND_HOVER),
                "$variant hover",
            )
            assertEquals(
                tokens.getValue(TokenKeyConstants.COLOR_INTERACTIVE_PRESSED),
                tokens.getValue(TokenKeyConstants.COMP_BUTTON_SECONDARY_BACKGROUND_ACTIVE),
                "$variant pressed",
            )
        }
    }
}
