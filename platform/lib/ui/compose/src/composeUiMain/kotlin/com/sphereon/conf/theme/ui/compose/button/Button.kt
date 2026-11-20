/*
 * Copyright 2023-2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.sphereon.conf.theme.ui.compose.button

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import com.sphereon.conf.theme.ui.compose.ComponentTheme
import com.sphereon.conf.theme.ui.compose.parseColor
import com.sphereon.conf.theme.ui.compose.parseDp
import com.sphereon.conf.theme.ui.compose.tokenFill
import com.sphereon.conf.theme.ui.compose.tokenGradient
import com.sphereon.conf.theme.ui.compose.tokens.LocalButtonTokens
import androidx.compose.ui.tooling.preview.Preview

enum class ButtonVariant { Primary, Secondary, Ghost, Outline }

@Composable
fun Button(
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    variant: ButtonVariant = ButtonVariant.Primary,
    enabled: Boolean = true,
    content: @Composable RowScope.() -> Unit,
) {
    val tokens = LocalButtonTokens.current
    val radius =
        when (variant) {
            ButtonVariant.Primary -> parseDp(tokens.primaryRadius, 12.dp)
            ButtonVariant.Secondary -> parseDp(tokens.secondaryRadius, 12.dp)
            ButtonVariant.Ghost, ButtonVariant.Outline -> parseDp(tokens.primaryRadius, 12.dp)
        }
    val shape = RoundedCornerShape(radius)
    val padding =
        PaddingValues(
            horizontal = parseDp(tokens.primaryPaddingX, 24.dp),
            vertical = parseDp(tokens.primaryPaddingY, 12.dp),
        )
    // The height tokens are the design system's minimum button height. A caller's own modifier is
    // applied after it, so a caller can still ask for more height but never less.
    val minHeight =
        parseDp(
            when (variant) {
                ButtonVariant.Primary, ButtonVariant.Outline -> tokens.primaryHeight
                ButtonVariant.Secondary -> tokens.secondaryHeight
                ButtonVariant.Ghost -> tokens.ghostHeight
            },
            42.dp,
        )
    val sizedModifier = Modifier.heightIn(min = minHeight).then(modifier)

    when (variant) {
        ButtonVariant.Primary -> {
            // The primary background token holds the brand gradient by default, which is not a
            // Color. Resolve it as a fill: Material gets a transparent container and the gradient
            // is painted behind it. A flat token still takes the plain Material path.
            val fill = tokenFill(tokens.primaryBackground, MaterialTheme.colorScheme.primary)
            val fg = parseColor(tokens.primaryForeground)
            // Disabled uses onSurface tints rather than an alpha-faded brand color: a translucent
            // brand fill with translucent white text is illegible on light surfaces.
            val disabledBase = MaterialTheme.colorScheme.onSurface
            androidx.compose.material3.Button(
                onClick = onClick,
                // Only paint the gradient while enabled; disabled uses the flat disabled container.
                modifier = if (enabled) sizedModifier.tokenGradient(fill, shape) else sizedModifier,
                enabled = enabled,
                colors =
                    ButtonDefaults.buttonColors(
                        containerColor = if (enabled) fill.containerColor else Color.Transparent,
                        contentColor = fg,
                        disabledContainerColor = disabledBase.copy(alpha = 0.12f),
                        disabledContentColor = disabledBase.copy(alpha = 0.38f),
                    ),
                shape = shape,
                contentPadding = padding,
                content = content,
            )
        }

        ButtonVariant.Secondary -> {
            val bg = parseColor(tokens.secondaryBackground)
            val fg = parseColor(tokens.secondaryForeground)
            val borderColor = parseColor(tokens.secondaryBorder)
            val borderWidth = parseDp(tokens.secondaryBorderWidth, 1.dp)
            val disabledBase = MaterialTheme.colorScheme.onSurface
            OutlinedButton(
                onClick = onClick,
                modifier = sizedModifier,
                enabled = enabled,
                colors =
                    ButtonDefaults.outlinedButtonColors(
                        containerColor = bg,
                        contentColor = fg,
                        disabledContainerColor = disabledBase.copy(alpha = 0.12f),
                        disabledContentColor = disabledBase.copy(alpha = 0.38f),
                    ),
                border = BorderStroke(borderWidth, borderColor),
                shape = shape,
                contentPadding = padding,
                content = content,
            )
        }

        ButtonVariant.Outline -> {
            // Text and border need a solid colour. The primary background token is the brand
            // gradient, which is invalid for both, so read the flat brand role instead.
            val fg = MaterialTheme.colorScheme.primary
            val borderColor = MaterialTheme.colorScheme.primary
            OutlinedButton(
                onClick = onClick,
                modifier = sizedModifier,
                enabled = enabled,
                colors =
                    ButtonDefaults.outlinedButtonColors(
                        containerColor = Color.Transparent,
                        contentColor = fg,
                    ),
                border = BorderStroke(1.dp, borderColor),
                shape = shape,
                contentPadding = padding,
                content = content,
            )
        }

        ButtonVariant.Ghost -> {
            val fg = parseColor(tokens.ghostForeground)
            TextButton(
                onClick = onClick,
                modifier = sizedModifier,
                enabled = enabled,
                colors =
                    ButtonDefaults.textButtonColors(
                        contentColor = fg,
                        disabledContentColor = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.38f),
                    ),
                shape = shape,
                contentPadding = padding,
                content = content,
            )
        }
    }
}

@Preview
@Composable
private fun ButtonPreview() {
    androidx.compose.material3.MaterialTheme {
        ComponentTheme {
            androidx.compose.foundation.layout.Column(
                verticalArrangement =
                    androidx.compose.foundation.layout.Arrangement
                        .spacedBy(8.dp),
            ) {
                Button(onClick = {}, variant = ButtonVariant.Primary) { androidx.compose.material3.Text("Primary") }
                Button(onClick = {}, variant = ButtonVariant.Secondary) { androidx.compose.material3.Text("Secondary") }
                Button(onClick = {}, variant = ButtonVariant.Outline) { androidx.compose.material3.Text("Outline") }
                Button(onClick = {}, variant = ButtonVariant.Ghost) { androidx.compose.material3.Text("Ghost") }
                Button(onClick = {}, enabled = false) { androidx.compose.material3.Text("Disabled") }
            }
        }
    }
}
