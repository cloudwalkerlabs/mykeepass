package com.cloudwalkerlabs.mykeepass.ui

import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.isCtrlPressed
import androidx.compose.ui.input.key.isMetaPressed
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onPreviewKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.unit.dp
import com.cloudwalkerlabs.mykeepass.ui.screens.LayoutMode
import com.cloudwalkerlabs.mykeepass.ui.screens.LockedScreen
import com.cloudwalkerlabs.mykeepass.ui.screens.WorkspaceScreen
import com.cloudwalkerlabs.mykeepass.ui.state.VaultAppController
import com.cloudwalkerlabs.mykeepass.ui.theme.MyKeePassTheme

/**
 * Shared Compose Multiplatform root UI for Desktop, Android, and iOS.
 *
 * Adapts automatically across Compact (<600dp phone), Medium (600..839dp tablet),
 * and Expanded (>=840dp desktop) widths while keeping authoritative vault state in Rust.
 */
@Composable
fun MyKeePassApp(
    controller: VaultAppController,
    supportsKeyfilePicker: Boolean = true,
    modifier: Modifier = Modifier,
) {
    val state by controller.uiState.collectAsState()
    val searchFocusRequester = remember { FocusRequester() }
    var compactShowingDetail by remember { mutableStateOf(false) }

    // Ensure compact detail navigation resets immediately whenever the vault locks.
    LaunchedEffect(state.unlocked?.session) {
        if (state.unlocked == null) {
            compactShowingDetail = false
        }
    }

    MyKeePassTheme(darkTheme = state.darkTheme) {
        BoxWithConstraints(
            modifier = modifier
                .fillMaxSize()
                .onPreviewKeyEvent { event ->
                    if (event.type != KeyEventType.KeyDown) return@onPreviewKeyEvent false
                    val unlocked = state.unlocked ?: return@onPreviewKeyEvent false
                    val cmd = event.isMetaPressed || event.isCtrlPressed
                    when {
                        cmd && event.key == Key.F -> {
                            compactShowingDetail = false
                            runCatching { searchFocusRequester.requestFocus() }
                            true
                        }
                        cmd && event.key == Key.L -> {
                            controller.lockVault()
                            true
                        }
                        cmd && event.key == Key.S -> {
                            if (unlocked.editor != null) {
                                controller.saveEditedEntry()
                            } else if (unlocked.dirty) {
                                controller.saveVaultExplicit()
                            }
                            true
                        }
                        event.key == Key.Escape -> {
                            if (unlocked.editor != null) {
                                controller.cancelEditing()
                                true
                            } else {
                                false
                            }
                        }
                        else -> false
                    }
                },
        ) {
            val layoutMode = when {
                maxWidth < 600.dp -> LayoutMode.COMPACT
                maxWidth < 840.dp -> LayoutMode.MEDIUM
                else -> LayoutMode.EXPANDED
            }

            val unlocked = state.unlocked
            if (unlocked == null) {
                LockedScreen(
                    state = state,
                    onToggleTheme = controller::toggleTheme,
                    onDismissBanner = controller::dismissBanner,
                    onSelectMode = controller::setLockedMode,
                    onSelectVaultFile = controller::selectVaultFile,
                    onSelectKeyfile = controller::selectKeyfile,
                    onClearKeyfile = controller::clearKeyfile,
                    onCreateVaultNameChange = controller::updateCreateVaultName,
                    onPasswordChange = controller::updateMasterPassword,
                    onTogglePasswordVisibility = controller::toggleMasterPasswordVisibility,
                    onSubmit = controller::submitLockedForm,
                    supportsKeyfilePicker = supportsKeyfilePicker,
                )
            } else {
                WorkspaceScreen(
                    state = state,
                    unlocked = unlocked,
                    layoutMode = layoutMode,
                    compactShowingDetail = compactShowingDetail,
                    searchFocusRequester = searchFocusRequester,
                    onToggleTheme = controller::toggleTheme,
                    onDismissBanner = controller::dismissBanner,
                    onLock = controller::lockVault,
                    onSaveVault = controller::saveVaultExplicit,
                    onQueryChange = controller::updateSearchQuery,
                    onFilterChange = controller::updateFilter,
                    onSelectEntry = { id ->
                        controller.selectEntry(id)
                        if (layoutMode == LayoutMode.COMPACT) {
                            compactShowingDetail = true
                        }
                    },
                    onCompactBack = {
                        compactShowingDetail = false
                    },
                    onLoadMore = controller::loadMoreEntries,
                    onToggleRevealField = controller::toggleRevealField,
                    onStartEditing = controller::startEditingSelectedEntry,
                    onCancelEditing = controller::cancelEditing,
                    onUpdateEditor = controller::updateEditor,
                    onRevealEditorPassword = controller::loadCurrentPasswordIntoEditor,
                    onSaveEditedEntry = controller::saveEditedEntry,
                )
            }
        }
    }
}
