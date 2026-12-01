package com.cloudwalkerlabs.mykeepass.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.cloudwalkerlabs.mykeepass.protocol.EntryDetail
import com.cloudwalkerlabs.mykeepass.protocol.EntrySummary
import com.cloudwalkerlabs.mykeepass.protocol.ProtocolUuid
import com.cloudwalkerlabs.mykeepass.protocol.SearchFilter
import com.cloudwalkerlabs.mykeepass.ui.components.MyKeePassBanner
import com.cloudwalkerlabs.mykeepass.ui.components.MyKeePassCard
import com.cloudwalkerlabs.mykeepass.ui.components.MyKeePassPill
import com.cloudwalkerlabs.mykeepass.ui.components.MyKeePassTextField
import com.cloudwalkerlabs.mykeepass.ui.components.PrimaryActionButton
import com.cloudwalkerlabs.mykeepass.ui.components.SecondaryActionButton
import com.cloudwalkerlabs.mykeepass.ui.components.ThemeToggleButton
import com.cloudwalkerlabs.mykeepass.ui.icons.MyKeePassIcons
import com.cloudwalkerlabs.mykeepass.ui.state.EntryEditorDraft
import com.cloudwalkerlabs.mykeepass.ui.state.UnlockedVaultState
import com.cloudwalkerlabs.mykeepass.ui.state.VaultUiState
import com.cloudwalkerlabs.mykeepass.ui.theme.LocalMyKeePassPalette

enum class LayoutMode {
    COMPACT,
    MEDIUM,
    EXPANDED,
}

@Composable
fun WorkspaceScreen(
    state: VaultUiState,
    unlocked: UnlockedVaultState,
    layoutMode: LayoutMode,
    compactShowingDetail: Boolean,
    searchFocusRequester: FocusRequester,
    onToggleTheme: () -> Unit,
    onDismissBanner: () -> Unit,
    onLock: () -> Unit,
    onSaveVault: () -> Unit,
    onQueryChange: (String) -> Unit,
    onFilterChange: (SearchFilter) -> Unit,
    onSelectEntry: (ProtocolUuid) -> Unit,
    onCompactBack: () -> Unit,
    onLoadMore: () -> Unit,
    onToggleRevealField: (String) -> Unit,
    onStartEditing: () -> Unit,
    onCancelEditing: () -> Unit,
    onUpdateEditor: ((EntryEditorDraft) -> EntryEditorDraft) -> Unit,
    onRevealEditorPassword: () -> Unit,
    onSaveEditedEntry: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = LocalMyKeePassPalette.current

    Column(
        modifier = modifier
            .fillMaxSize()
            .background(palette.bgCanvas)
            .safeDrawingPadding()
            .imePadding(),
    ) {
        // Top workspace bar
        WorkspaceTopBar(
            state = state,
            unlocked = unlocked,
            layoutMode = layoutMode,
            showBackButton = layoutMode == LayoutMode.COMPACT && compactShowingDetail,
            onBack = onCompactBack,
            onToggleTheme = onToggleTheme,
            onSaveVault = onSaveVault,
            onLock = onLock,
        )
        HorizontalDivider(color = palette.border, thickness = 1.dp)

        if (state.bannerError != null) {
            MyKeePassBanner(
                message = state.bannerError,
                isError = true,
                onDismiss = onDismissBanner,
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp).testTag("error_banner"),
            )
        } else if (state.bannerInfo != null) {
            MyKeePassBanner(
                message = state.bannerInfo,
                isError = false,
                onDismiss = onDismissBanner,
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp).testTag("info_banner"),
            )
        }

        when (layoutMode) {
            LayoutMode.EXPANDED -> {
                Row(modifier = Modifier.weight(1f).fillMaxWidth()) {
                    FilterRail(
                        activeFilter = unlocked.filter,
                        entryCount = unlocked.entries.size,
                        hasMore = unlocked.nextCursor != null,
                        lastSearchMs = unlocked.lastSearchDurationMs,
                        onSelectFilter = onFilterChange,
                        modifier = Modifier.width(210.dp).fillMaxHeight(),
                    )
                    VerticalDivider(color = palette.border, thickness = 1.dp)
                    EntryListPane(
                        unlocked = unlocked,
                        searchFocusRequester = searchFocusRequester,
                        showFilterChips = false,
                        onQueryChange = onQueryChange,
                        onFilterChange = onFilterChange,
                        onSelectEntry = onSelectEntry,
                        onLoadMore = onLoadMore,
                        modifier = Modifier.width(340.dp).fillMaxHeight(),
                    )
                    VerticalDivider(color = palette.border, thickness = 1.dp)
                    EntryDetailPane(
                        unlocked = unlocked,
                        onToggleRevealField = onToggleRevealField,
                        onStartEditing = onStartEditing,
                        onCancelEditing = onCancelEditing,
                        onUpdateEditor = onUpdateEditor,
                        onRevealEditorPassword = onRevealEditorPassword,
                        onSaveEditedEntry = onSaveEditedEntry,
                        modifier = Modifier.weight(1f).fillMaxHeight(),
                    )
                }
            }
            LayoutMode.MEDIUM -> {
                Row(modifier = Modifier.weight(1f).fillMaxWidth()) {
                    EntryListPane(
                        unlocked = unlocked,
                        searchFocusRequester = searchFocusRequester,
                        showFilterChips = true,
                        onQueryChange = onQueryChange,
                        onFilterChange = onFilterChange,
                        onSelectEntry = onSelectEntry,
                        onLoadMore = onLoadMore,
                        modifier = Modifier.width(300.dp).fillMaxHeight(),
                    )
                    VerticalDivider(color = palette.border, thickness = 1.dp)
                    EntryDetailPane(
                        unlocked = unlocked,
                        onToggleRevealField = onToggleRevealField,
                        onStartEditing = onStartEditing,
                        onCancelEditing = onCancelEditing,
                        onUpdateEditor = onUpdateEditor,
                        onRevealEditorPassword = onRevealEditorPassword,
                        onSaveEditedEntry = onSaveEditedEntry,
                        modifier = Modifier.weight(1f).fillMaxHeight(),
                    )
                }
            }
            LayoutMode.COMPACT -> {
                if (compactShowingDetail && unlocked.selectedEntryId != null) {
                    EntryDetailPane(
                        unlocked = unlocked,
                        onToggleRevealField = onToggleRevealField,
                        onStartEditing = onStartEditing,
                        onCancelEditing = onCancelEditing,
                        onUpdateEditor = onUpdateEditor,
                        onRevealEditorPassword = onRevealEditorPassword,
                        onSaveEditedEntry = onSaveEditedEntry,
                        modifier = Modifier.weight(1f).fillMaxWidth(),
                    )
                } else {
                    EntryListPane(
                        unlocked = unlocked,
                        searchFocusRequester = searchFocusRequester,
                        showFilterChips = true,
                        onQueryChange = onQueryChange,
                        onFilterChange = onFilterChange,
                        onSelectEntry = onSelectEntry,
                        onLoadMore = onLoadMore,
                        modifier = Modifier.weight(1f).fillMaxWidth(),
                    )
                }
            }
        }
    }
}

@Composable
private fun WorkspaceTopBar(
    state: VaultUiState,
    unlocked: UnlockedVaultState,
    layoutMode: LayoutMode,
    showBackButton: Boolean,
    onBack: () -> Unit,
    onToggleTheme: () -> Unit,
    onSaveVault: () -> Unit,
    onLock: () -> Unit,
) {
    val palette = LocalMyKeePassPalette.current
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .background(palette.bgSidebar)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (showBackButton) {
            IconButton(
                onClick = onBack,
                modifier = Modifier.size(44.dp).testTag("compact_back_button"),
            ) {
                Icon(
                    imageVector = MyKeePassIcons.ArrowBack,
                    contentDescription = "Back to entries",
                    tint = palette.textPrimary,
                    modifier = Modifier.size(20.dp),
                )
            }
        } else {
            Box(
                modifier = Modifier
                    .size(34.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(palette.accentSoft)
                    .border(1.dp, palette.accent.copy(alpha = 0.45f), RoundedCornerShape(8.dp)),
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    imageVector = MyKeePassIcons.ShieldLock,
                    contentDescription = null,
                    tint = palette.accent,
                    modifier = Modifier.size(18.dp),
                )
            }
        }

        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = unlocked.vaultDisplayName,
                style = MaterialTheme.typography.titleMedium,
                color = palette.textPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.semantics { heading() }.testTag("vault_title"),
            )
            if (layoutMode != LayoutMode.COMPACT) {
                Text(
                    text = "rev ${unlocked.committedRevision.value} · ${if (unlocked.dirty) "Unsaved changes" else "Saved"}",
                    style = MaterialTheme.typography.bodySmall,
                    color = if (unlocked.dirty) palette.warning else palette.textMuted,
                    modifier = Modifier.testTag("vault_revision_status"),
                )
            }
        }

        if (layoutMode == LayoutMode.EXPANDED) {
            MyKeePassPill(
                text = if (unlocked.dirty) "Unsaved" else "Saved · rev ${unlocked.committedRevision.value}",
                color = if (unlocked.dirty) palette.warning else palette.success,
                modifier = Modifier.testTag("save_state_pill"),
            )
        }

        if (unlocked.dirty) {
            PrimaryActionButton(
                text = if (layoutMode == LayoutMode.COMPACT) "Save" else "Save Vault",
                onClick = onSaveVault,
                enabled = !unlocked.saving,
                icon = MyKeePassIcons.Save,
                modifier = Modifier.testTag("save_vault_button"),
            )
        }

        ThemeToggleButton(
            darkTheme = state.darkTheme,
            onToggle = onToggleTheme,
            modifier = Modifier.testTag("theme_toggle"),
        )

        SecondaryActionButton(
            text = "Lock",
            onClick = onLock,
            icon = MyKeePassIcons.Lock,
            modifier = Modifier.testTag("lock_button"),
        )
    }
}

@Composable
private fun FilterRail(
    activeFilter: SearchFilter,
    entryCount: Int,
    hasMore: Boolean,
    lastSearchMs: Double?,
    onSelectFilter: (SearchFilter) -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = LocalMyKeePassPalette.current
    Column(
        modifier = modifier
            .background(palette.bgSidebar)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text(
            text = "VIEWS",
            style = MaterialTheme.typography.labelSmall,
            color = palette.textMuted,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
        )
        filterOptions.forEach { (filter, label) ->
            val isSelected = activeFilter == filter
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(7.dp))
                    .background(if (isSelected) palette.bgSelected else palette.bgSidebar)
                    .then(
                        if (isSelected) {
                            Modifier.border(1.dp, palette.accent.copy(alpha = 0.5f), RoundedCornerShape(7.dp))
                        } else {
                            Modifier
                        },
                    )
                    .semantics { selected = isSelected }
                    .clickable(role = Role.Tab) { onSelectFilter(filter) }
                    .padding(horizontal = 10.dp, vertical = 10.dp)
                    .testTag("filter_${filter.name.lowercase()}"),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = label,
                    style = MaterialTheme.typography.labelLarge,
                    color = if (isSelected) palette.accent else palette.textPrimary,
                )
            }
        }

        Spacer(Modifier.weight(1f))

        MyKeePassCard(
            backgroundColor = palette.bgSubtle,
            padding = 10.dp,
        ) {
            Text(
                text = "Loaded: $entryCount${if (hasMore) "+" else ""}",
                style = MaterialTheme.typography.labelSmall,
                color = palette.textPrimary,
            )
            if (lastSearchMs != null) {
                Spacer(Modifier.height(2.dp))
                val formatted = ((lastSearchMs * 10.0).toInt() / 10.0).toString()
                Text(
                    text = "Query: ${formatted} ms",
                    style = MaterialTheme.typography.labelSmall,
                    color = palette.textMuted,
                    modifier = Modifier.testTag("search_timing_label"),
                )
            }
            Spacer(Modifier.height(6.dp))
            Text(
                text = "Shortcuts: Ctrl/⌘F search · Ctrl/⌘S save · Ctrl/⌘L lock",
                style = MaterialTheme.typography.bodySmall,
                color = palette.textMuted,
            )
        }
    }
}

@Composable
private fun EntryListPane(
    unlocked: UnlockedVaultState,
    searchFocusRequester: FocusRequester,
    showFilterChips: Boolean,
    onQueryChange: (String) -> Unit,
    onFilterChange: (SearchFilter) -> Unit,
    onSelectEntry: (ProtocolUuid) -> Unit,
    onLoadMore: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = LocalMyKeePassPalette.current
    Column(
        modifier = modifier
            .background(palette.bgCanvas)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        MyKeePassTextField(
            value = unlocked.query,
            onValueChange = onQueryChange,
            label = "Search entries",
            placeholder = "Title, username, URL...",
            leadingIcon = {
                Icon(
                    imageVector = MyKeePassIcons.Search,
                    contentDescription = null,
                    tint = palette.textMuted,
                    modifier = Modifier.size(18.dp),
                )
            },
            trailingIcon = {
                if (unlocked.searching) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = palette.accent,
                    )
                } else if (unlocked.query.isNotEmpty()) {
                    IconButton(
                        onClick = { onQueryChange("") },
                        modifier = Modifier.testTag("clear_search_button"),
                    ) {
                        Icon(
                            imageVector = MyKeePassIcons.Close,
                            contentDescription = "Clear search",
                            tint = palette.textMuted,
                            modifier = Modifier.size(16.dp),
                        )
                    }
                }
            },
            modifier = Modifier
                .focusRequester(searchFocusRequester)
                .testTag("search_input"),
        )

        if (showFilterChips) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                filterOptions.forEach { (filter, label) ->
                    val active = unlocked.filter == filter
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .background(if (active) palette.accentSoft else palette.bgSubtle)
                            .border(
                                1.dp,
                                if (active) palette.accent.copy(alpha = 0.55f) else palette.border,
                                RoundedCornerShape(999.dp),
                            )
                            .semantics { selected = active }
                            .clickable(role = Role.Tab) { onFilterChange(filter) }
                            .padding(horizontal = 12.dp, vertical = 7.dp)
                            .testTag("chip_${filter.name.lowercase()}"),
                    ) {
                        Text(
                            text = label,
                            style = MaterialTheme.typography.labelMedium,
                            color = if (active) palette.accent else palette.textMuted,
                        )
                    }
                }
            }
        }

        if (unlocked.entries.isEmpty() && !unlocked.searching) {
            MyKeePassCard(
                modifier = Modifier.fillMaxWidth(),
                backgroundColor = palette.bgSubtle,
                padding = 20.dp,
            ) {
                Text(
                    text = if (unlocked.query.isNotBlank() || unlocked.filter != SearchFilter.ALL) {
                        "No matching entries"
                    } else {
                        "This vault has no entries yet"
                    },
                    style = MaterialTheme.typography.titleMedium,
                    color = palette.textPrimary,
                    modifier = Modifier.testTag("empty_list_title"),
                )
                Spacer(Modifier.height(6.dp))
                Text(
                    text = if (unlocked.query.isNotBlank() || unlocked.filter != SearchFilter.ALL) {
                        "Try adjusting your search query or switching back to All Entries."
                    } else {
                        "Your KDBX 4.1 vault was created and saved cleanly. Entry creation and group management expand in M4 desktop parity."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.textMuted,
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f).fillMaxWidth().testTag("entry_list"),
                contentPadding = PaddingValues(bottom = 12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                items(
                    items = unlocked.entries,
                    key = { it.id.value },
                ) { entry ->
                    EntryRowCard(
                        entry = entry,
                        selected = unlocked.selectedEntryId == entry.id,
                        onClick = { onSelectEntry(entry.id) },
                    )
                }

                if (unlocked.nextCursor != null) {
                    item(key = "load_more") {
                        SecondaryActionButton(
                            text = if (unlocked.loadingMore) "Loading more..." else "Load more entries",
                            onClick = onLoadMore,
                            enabled = !unlocked.loadingMore,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 6.dp)
                                .testTag("load_more_button"),
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun EntryRowCard(
    entry: EntrySummary,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val palette = LocalMyKeePassPalette.current
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .semantics {
                this.selected = selected
                contentDescription = buildString {
                    append(entry.title.ifBlank { "Untitled entry" })
                    if (entry.username.isNotBlank()) append(", ${entry.username}")
                }
            }
            .clickable(onClick = onClick)
            .testTag("entry_row_${entry.id.value}"),
        color = if (selected) palette.bgSelected else palette.bgSurface,
        shape = RoundedCornerShape(8.dp),
        border = BorderStroke(
            1.dp,
            if (selected) palette.accent.copy(alpha = 0.6f) else palette.border,
        ),
    ) {
        Column(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = entry.title.ifBlank { "(Untitled)" },
                    style = MaterialTheme.typography.titleSmall,
                    color = palette.textPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (entry.hasPasskey) {
                    Spacer(Modifier.width(6.dp))
                    MyKeePassPill(text = "Passkey", color = palette.info)
                }
                if (entry.attachmentCount > 0) {
                    Spacer(Modifier.width(6.dp))
                    MyKeePassPill(text = "${entry.attachmentCount} file", color = palette.textMuted)
                }
            }
            if (entry.username.isNotBlank()) {
                Text(
                    text = entry.username,
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.textMuted,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (entry.url.isNotBlank()) {
                Text(
                    text = entry.url,
                    style = MaterialTheme.typography.labelSmall,
                    color = palette.accent,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@Composable
private fun EntryDetailPane(
    unlocked: UnlockedVaultState,
    onToggleRevealField: (String) -> Unit,
    onStartEditing: () -> Unit,
    onCancelEditing: () -> Unit,
    onUpdateEditor: ((EntryEditorDraft) -> EntryEditorDraft) -> Unit,
    onRevealEditorPassword: () -> Unit,
    onSaveEditedEntry: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = LocalMyKeePassPalette.current
    val scrollState = rememberScrollState()

    Box(
        modifier = modifier
            .background(palette.bgCanvas)
            .padding(16.dp),
    ) {
        val editor = unlocked.editor
        val detail = unlocked.selectedDetail

        when {
            editor != null -> {
                EntryEditorContent(
                    draft = editor,
                    saving = unlocked.saving,
                    onUpdateEditor = onUpdateEditor,
                    onRevealEditorPassword = onRevealEditorPassword,
                    onSave = onSaveEditedEntry,
                    onCancel = onCancelEditing,
                    modifier = Modifier.fillMaxSize().verticalScroll(scrollState),
                )
            }
            unlocked.loadingDetail && detail == null -> {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    CircularProgressIndicator(color = palette.accent)
                }
            }
            detail != null -> {
                EntryInspectorContent(
                    detail = detail,
                    revealedFields = unlocked.revealedFields,
                    revealingField = unlocked.revealingField,
                    onToggleRevealField = onToggleRevealField,
                    onStartEditing = onStartEditing,
                    modifier = Modifier.fillMaxSize().verticalScroll(scrollState),
                )
            }
            else -> {
                Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    MyKeePassCard(
                        backgroundColor = palette.bgSubtle,
                        padding = 24.dp,
                    ) {
                        Text(
                            text = "Select an entry to inspect",
                            style = MaterialTheme.typography.titleMedium,
                            color = palette.textPrimary,
                        )
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = "Protected secrets remain hidden in Rust until explicitly revealed.",
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.textMuted,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun EntryInspectorContent(
    detail: EntryDetail,
    revealedFields: Map<String, String>,
    revealingField: String?,
    onToggleRevealField: (String) -> Unit,
    onStartEditing: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = LocalMyKeePassPalette.current
    val summary = detail.summary
    val revealedPassword = revealedFields["Password"]

    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        // Entry header card
        MyKeePassCard(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = summary.title.ifBlank { "(Untitled Entry)" },
                        style = MaterialTheme.typography.titleLarge,
                        color = palette.textPrimary,
                        modifier = Modifier.semantics { heading() }.testTag("detail_title"),
                    )
                    if (summary.username.isNotBlank()) {
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = summary.username,
                            style = MaterialTheme.typography.bodyMedium,
                            color = palette.textMuted,
                            modifier = Modifier.testTag("detail_username"),
                        )
                    }
                }
                Spacer(Modifier.width(12.dp))
                PrimaryActionButton(
                    text = "Edit",
                    onClick = onStartEditing,
                    icon = MyKeePassIcons.Edit,
                    modifier = Modifier.testTag("edit_entry_button"),
                )
            }

            if (summary.hasPasskey || summary.attachmentCount > 0) {
                Spacer(Modifier.height(10.dp))
                @OptIn(ExperimentalLayoutApi::class)
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (summary.hasPasskey) {
                        MyKeePassPill(text = "Passkey (non-exportable)", color = palette.info)
                    }
                    if (summary.attachmentCount > 0) {
                        MyKeePassPill(
                            text = "${summary.attachmentCount} attachment${if (summary.attachmentCount == 1) "" else "s"}",
                            color = palette.accent,
                        )
                    }
                }
            }
        }

        // Credentials card
        MyKeePassCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = "Credentials",
                style = MaterialTheme.typography.titleSmall,
                color = palette.textMuted,
            )
            Spacer(Modifier.height(12.dp))

            InspectorFieldRow(
                label = "Username",
                value = summary.username.ifBlank { "—" },
                testTag = "inspector_username_value",
            )
            Spacer(Modifier.height(12.dp))

            // Protected password block with explicit reveal
            Text(
                text = "Password",
                style = MaterialTheme.typography.labelMedium,
                color = palette.textMuted,
            )
            Spacer(Modifier.height(6.dp))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(palette.bgSubtle)
                    .border(1.dp, palette.border, RoundedCornerShape(8.dp))
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = when {
                        !summary.hasPassword -> "(empty)"
                        revealedPassword != null -> revealedPassword
                        else -> "••••••••••••"
                    },
                    style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                    color = if (revealedPassword != null) palette.textPrimary else palette.textMuted,
                    modifier = Modifier.weight(1f).testTag("detail_password_value"),
                )
                if (summary.hasPassword) {
                    Spacer(Modifier.width(8.dp))
                    SecondaryActionButton(
                        text = when {
                            revealingField == "Password" -> "Revealing..."
                            revealedPassword != null -> "Hide"
                            else -> "Reveal"
                        },
                        onClick = { onToggleRevealField("Password") },
                        enabled = revealingField != "Password",
                        icon = if (revealedPassword != null) MyKeePassIcons.EyeOff else MyKeePassIcons.Eye,
                        modifier = Modifier.testTag("reveal_password_button"),
                    )
                }
            }

            if (summary.url.isNotBlank()) {
                Spacer(Modifier.height(12.dp))
                InspectorFieldRow(
                    label = "Website",
                    value = summary.url,
                    monospace = true,
                    testTag = "inspector_url_value",
                )
            }
        }

        // Notes card
        if (!detail.notes.isNullOrBlank()) {
            MyKeePassCard(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Notes",
                    style = MaterialTheme.typography.titleSmall,
                    color = palette.textMuted,
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    text = detail.notes ?: "",
                    style = MaterialTheme.typography.bodyMedium,
                    color = palette.textPrimary,
                    modifier = Modifier.testTag("detail_notes_value"),
                )
            }
        }

        // Custom / extra fields card
        val extraFields = detail.fields.filterNot {
            it.name == "Title" || it.name == "UserName" || it.name == "Password" || it.name == "URL" || it.name == "Notes"
        }
        if (extraFields.isNotEmpty()) {
            MyKeePassCard(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Additional Fields",
                    style = MaterialTheme.typography.titleSmall,
                    color = palette.textMuted,
                )
                Spacer(Modifier.height(10.dp))
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    extraFields.forEach { field ->
                        val revealed = revealedFields[field.name]
                        if (field.protected) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(palette.bgSubtle)
                                    .border(1.dp, palette.border, RoundedCornerShape(8.dp))
                                    .padding(horizontal = 12.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = field.name,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = palette.textMuted,
                                    )
                                    Text(
                                        text = revealed ?: "••••••••",
                                        style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                                        color = palette.textPrimary,
                                    )
                                }
                                SecondaryActionButton(
                                    text = if (revealed != null) "Hide" else "Reveal",
                                    onClick = { onToggleRevealField(field.name) },
                                    enabled = revealingField != field.name,
                                )
                            }
                        } else {
                            InspectorFieldRow(
                                label = field.name,
                                value = field.value ?: "",
                                monospace = field.name.startsWith("KPEX_"),
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun InspectorFieldRow(
    label: String,
    value: String,
    monospace: Boolean = false,
    testTag: String? = null,
) {
    val palette = LocalMyKeePassPalette.current
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = palette.textMuted,
        )
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(8.dp))
                .background(palette.bgSubtle)
                .border(1.dp, palette.border, RoundedCornerShape(8.dp))
                .padding(horizontal = 12.dp, vertical = 10.dp),
        ) {
            Text(
                text = value,
                style = if (monospace) {
                    MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)
                } else {
                    MaterialTheme.typography.bodyMedium
                },
                color = palette.textPrimary,
                modifier = if (testTag != null) Modifier.testTag(testTag) else Modifier,
            )
        }
    }
}

@Composable
private fun EntryEditorContent(
    draft: EntryEditorDraft,
    saving: Boolean,
    onUpdateEditor: ((EntryEditorDraft) -> EntryEditorDraft) -> Unit,
    onRevealEditorPassword: () -> Unit,
    onSave: () -> Unit,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = LocalMyKeePassPalette.current

    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        MyKeePassCard(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = "Edit Entry",
                    style = MaterialTheme.typography.titleLarge,
                    color = palette.textPrimary,
                    modifier = Modifier.semantics { heading() },
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    SecondaryActionButton(
                        text = "Cancel",
                        onClick = onCancel,
                        enabled = !saving,
                        modifier = Modifier.testTag("cancel_edit_button"),
                    )
                    PrimaryActionButton(
                        text = if (saving) "Saving..." else "Save Changes",
                        onClick = onSave,
                        enabled = !saving && draft.hasChanges,
                        icon = MyKeePassIcons.Save,
                        modifier = Modifier.testTag("save_edit_button"),
                    )
                }
            }

            Spacer(Modifier.height(16.dp))

            MyKeePassTextField(
                value = draft.title,
                onValueChange = { next -> onUpdateEditor { it.copy(title = next) } },
                label = "Title",
                enabled = !saving,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                modifier = Modifier.testTag("edit_title_input"),
            )
            Spacer(Modifier.height(12.dp))
            MyKeePassTextField(
                value = draft.username,
                onValueChange = { next -> onUpdateEditor { it.copy(username = next) } },
                label = "Username",
                enabled = !saving,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                modifier = Modifier.testTag("edit_username_input"),
            )
            Spacer(Modifier.height(12.dp))
            MyKeePassTextField(
                value = draft.url,
                onValueChange = { next -> onUpdateEditor { it.copy(url = next) } },
                label = "Website URL",
                placeholder = "https://example.com",
                enabled = !saving,
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Uri,
                    imeAction = ImeAction.Next,
                ),
                modifier = Modifier.testTag("edit_url_input"),
            )
            Spacer(Modifier.height(12.dp))
            MyKeePassTextField(
                value = draft.password,
                onValueChange = { next ->
                    onUpdateEditor { it.copy(password = next, passwordDirty = true) }
                },
                label = "Password",
                placeholder = if (!draft.passwordDirty && draft.originalPassword == null) {
                    "Unchanged (type to replace or reveal current)"
                } else {
                    "Enter password"
                },
                enabled = !saving,
                visualTransformation = if (draft.passwordVisible) {
                    VisualTransformation.None
                } else {
                    PasswordVisualTransformation()
                },
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password,
                    imeAction = ImeAction.Next,
                ),
                trailingIcon = {
                    IconButton(
                        onClick = {
                            if (!draft.passwordVisible && draft.originalPassword == null && !draft.passwordDirty) {
                                onRevealEditorPassword()
                            } else {
                                onUpdateEditor { it.copy(passwordVisible = !it.passwordVisible) }
                            }
                        },
                        modifier = Modifier.testTag("edit_toggle_password"),
                    ) {
                        Icon(
                            imageVector = if (draft.passwordVisible) MyKeePassIcons.EyeOff else MyKeePassIcons.Eye,
                            contentDescription = if (draft.passwordVisible) "Hide password" else "Reveal password",
                            tint = palette.textMuted,
                            modifier = Modifier.size(20.dp),
                        )
                    }
                },
                modifier = Modifier.testTag("edit_password_input"),
            )
            Spacer(Modifier.height(12.dp))
            MyKeePassTextField(
                value = draft.notes,
                onValueChange = { next -> onUpdateEditor { it.copy(notes = next) } },
                label = "Notes",
                singleLine = false,
                minLines = 3,
                maxLines = 8,
                enabled = !saving,
                modifier = Modifier.testTag("edit_notes_input"),
            )
        }
    }
}

private val filterOptions = listOf(
    SearchFilter.ALL to "All Entries",
    SearchFilter.PASSKEYS to "Passkeys",
    SearchFilter.ATTACHMENTS to "Attachments",
    SearchFilter.RECYCLE_BIN to "Recycle Bin",
)
