/*
 * Copyright 2026 Sphereon International B.V.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 */

package com.sphereon.wallet.interaction.presenter.contracts

import kotlinx.serialization.decodeFromString
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class WalletRichTextListContractTest {
    private val json = Json { encodeDefaults = true }

    private fun run(text: String) = WalletRichTextRunPresentation(text, bold = false, italic = false, underline = false, externalLink = null)

    @Test
    fun storedPresentationsWithoutListsStillDecode() {
        val stored = """[{"type":"heading","level":2,"runs":[{"text":"Steps","bold":false,"italic":false,"underline":false,"externalLink":null}]},""" +
            """{"type":"paragraph","runs":[{"text":"Assess the home","bold":true,"italic":false,"underline":false,"externalLink":null}]}]"""
        val blocks = json.decodeFromString<List<WalletRichTextBlockPresentation>>(stored)
        assertEquals(listOf("Steps", "Assess the home"), blocks.flatMap { it.allRuns() }.map { it.text })
    }

    @Test
    fun listsRoundTripWithTheirNumberingAndNesting() {
        val list = WalletRichTextBlockPresentation.ListBlock(
            ordered = true,
            start = 3,
            items = listOf(
                WalletRichTextListItemPresentation(
                    listOf(
                        WalletRichTextBlockPresentation.Paragraph(listOf(run("Plan the care"))),
                        WalletRichTextBlockPresentation.ListBlock(ordered = false, items = listOf(WalletRichTextListItemPresentation(listOf(WalletRichTextBlockPresentation.Paragraph(listOf(run("hygiene"))))))),
                    ),
                ),
            ),
        )
        val encoded = json.encodeToString<WalletRichTextBlockPresentation>(list)
        assertEquals(true, encoded.contains("\"type\":\"list\""))
        assertEquals(list, json.decodeFromString<WalletRichTextBlockPresentation>(encoded))
        assertEquals(listOf("Plan the care", "hygiene"), list.allRuns().map { it.text })
    }

    @Test
    fun boundsAreEnforcedOnConstruction() {
        val item = WalletRichTextListItemPresentation(listOf(WalletRichTextBlockPresentation.Paragraph(listOf(run("x")))))
        assertFailsWith<IllegalArgumentException> {
            WalletRichTextBlockPresentation.ListBlock(ordered = false, items = List(WalletRichTextBlockPresentation.ListBlock.MAX_ITEMS + 1) { item })
        }
        assertFailsWith<IllegalArgumentException> { WalletRichTextBlockPresentation.ListBlock(ordered = true, items = listOf(item), start = -1) }
        assertFailsWith<IllegalArgumentException> {
            WalletRichTextListItemPresentation(List(WalletRichTextListItemPresentation.MAX_BLOCKS + 1) { WalletRichTextBlockPresentation.Paragraph(listOf(run("x"))) })
        }
    }
}
