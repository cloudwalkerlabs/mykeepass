package com.cloudwalkerlabs.mykeepass.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.cloudwalkerlabs.mykeepass.ui.components.MyKeePassBanner
import com.cloudwalkerlabs.mykeepass.ui.components.MyKeePassCard
import com.cloudwalkerlabs.mykeepass.ui.components.MyKeePassPill
import com.cloudwalkerlabs.mykeepass.ui.components.MyKeePassTextField
import com.cloudwalkerlabs.mykeepass.ui.components.PrimaryActionButton
import com.cloudwalkerlabs.mykeepass.ui.components.SecondaryActionButton
import com.cloudwalkerlabs.mykeepass.ui.components.ThemeToggleButton
import com.cloudwalkerlabs.mykeepass.ui.icons.MyKeePassIcons
import com.cloudwalkerlabs.mykeepass.ui.state.EnginePhase
import com.cloudwalkerlabs.mykeepass.ui.state.LockedMode
import com.cloudwalkerlabs.mykeepass.ui.state.VaultUiState
import com.cloudwalkerlabs.mykeepass.ui.theme.LocalMyKeePassPalette

@Composable
fun LockedScreen(
    state: VaultUiState,
    onToggleTheme: () -> Unit,
    onDismissBanner: () -> Unit,
    onSelectMode: (LockedMode) -> Unit,
    onSelectVaultFile: () -> Unit,
    onSelectKeyfile: () -> Unit,
    onClearKeyfile: () -> Unit,
    onCreateVaultNameChange: (String) -> Unit,
    onPasswordChange: (String) -> Unit,
    onTogglePasswordVisibility: () -> Unit,
    onSubmit: () -> Unit,
    supportsKeyfilePicker: Boolean,
    modifier: Modifier = Modifier,
) {
    val palette = LocalMyKeePassPalette.current
    val scrollState = rememberScrollState()

    Box(
        modifier = modifier
            .fillMaxSize()
            .background(palette.bgCanvas)
            .safeDrawingPadding()
            .imePadding()
            .padding(horizontal = 20.dp, vertical = 16.dp),
        contentAlignment = Alignment.Center,
    ) {
        Column(
            modifier = Modifier
                .widthIn(max = 500.dp)
                .fillMaxWidth()
                .verticalScroll(scrollState),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            // Top bar with brand identity and theme toggle
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(44.dp)
                            .clip(RoundedCornerShape(10.dp))
                            .background(palette.accentSoft)
                            .border(1.dp, palette.accent.copy(alpha = 0.45f), RoundedCornerShape(10.dp)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            imageVector = MyKeePassIcons.ShieldLock,
                            contentDescription = null,
                            tint = palette.accent,
                            modifier = Modifier.size(24.dp),
                        )
                    }
                    Column {
                        Text(
                            text = "MyKeePass",
                            style = MaterialTheme.typography.headlineSmall,
                            color = palette.textPrimary,
                            modifier = Modifier.semantics { heading() },
                        )
                        Text(
                            text = "KDBX 4.1 Vault · Pure-Rust Engine",
                            style = MaterialTheme.typography.bodySmall,
                            color = palette.textMuted,
                        )
                    }
                }
                ThemeToggleButton(
                    darkTheme = state.darkTheme,
                    onToggle = onToggleTheme,
                    modifier = Modifier.testTag("theme_toggle"),
                )
            }

            if (state.bannerError != null) {
                MyKeePassBanner(
                    message = state.bannerError,
                    isError = true,
                    onDismiss = onDismissBanner,
                    modifier = Modifier.testTag("error_banner"),
                )
            } else if (state.bannerInfo != null) {
                MyKeePassBanner(
                    message = state.bannerInfo,
                    isError = false,
                    onDismiss = onDismissBanner,
                    modifier = Modifier.testTag("info_banner"),
                )
            }

            MyKeePassCard(
                modifier = Modifier.fillMaxWidth(),
                padding = 20.dp,
            ) {
                // Mode switcher (Unlock vs Create)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(palette.bgSubtle)
                        .border(1.dp, palette.border, RoundedCornerShape(8.dp))
                        .padding(4.dp),
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    ModeSegmentButton(
                        label = "Unlock Vault",
                        selected = state.lockedMode == LockedMode.UNLOCK,
                        onClick = { onSelectMode(LockedMode.UNLOCK) },
                        modifier = Modifier.weight(1f).testTag("mode_unlock"),
                    )
                    ModeSegmentButton(
                        label = "Create Vault",
                        selected = state.lockedMode == LockedMode.CREATE,
                        onClick = { onSelectMode(LockedMode.CREATE) },
                        modifier = Modifier.weight(1f).testTag("mode_create"),
                    )
                }

                Spacer(Modifier.height(18.dp))

                // Scoped vault file picker section
                Text(
                    text = if (state.lockedMode == LockedMode.CREATE) "Destination File" else "Vault File",
                    style = MaterialTheme.typography.labelLarge,
                    color = palette.textPrimary,
                )
                Spacer(Modifier.height(6.dp))
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    color = palette.bgSubtle,
                    shape = RoundedCornerShape(8.dp),
                    border = BorderStroke(
                        1.dp,
                        if (state.selectedVaultHandle != null) palette.accent.copy(alpha = 0.55f) else palette.border,
                    ),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Icon(
                            imageVector = MyKeePassIcons.FolderOpen,
                            contentDescription = null,
                            tint = if (state.selectedVaultHandle != null) palette.accent else palette.textMuted,
                            modifier = Modifier.size(20.dp),
                        )
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = state.selectedVaultLabel ?: if (state.lockedMode == LockedMode.CREATE) {
                                    "No destination chosen yet"
                                } else {
                                    "No vault file selected"
                                },
                                style = MaterialTheme.typography.bodyMedium,
                                color = if (state.selectedVaultHandle != null) palette.textPrimary else palette.textMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.testTag("selected_vault_label"),
                            )
                            Text(
                                text = if (state.selectedVaultHandle != null) {
                                    "Scoped file handle ready"
                                } else {
                                    "Uses native scoped file access (.kdbx)"
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = palette.textMuted,
                            )
                        }
                        SecondaryActionButton(
                            text = if (state.selectedVaultHandle != null) "Change" else "Choose...",
                            onClick = onSelectVaultFile,
                            enabled = state.enginePhase == EnginePhase.READY && !state.isBusy,
                            modifier = Modifier.testTag("choose_vault_button"),
                        )
                    }
                }

                if (state.lockedMode == LockedMode.CREATE) {
                    Spacer(Modifier.height(14.dp))
                    MyKeePassTextField(
                        value = state.createVaultName,
                        onValueChange = onCreateVaultNameChange,
                        label = "Vault Name",
                        placeholder = "Personal Vault",
                        enabled = !state.isBusy,
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                        modifier = Modifier.testTag("vault_name_input"),
                    )
                }

                Spacer(Modifier.height(14.dp))
                MyKeePassTextField(
                    value = state.masterPasswordInput,
                    onValueChange = onPasswordChange,
                    label = "Master Password",
                    placeholder = "Enter master password",
                    enabled = !state.isBusy,
                    visualTransformation = if (state.masterPasswordVisible) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Done,
                    ),
                    keyboardActions = KeyboardActions(onDone = { onSubmit() }),
                    trailingIcon = {
                        IconButton(
                            onClick = onTogglePasswordVisibility,
                            modifier = Modifier.testTag("toggle_master_password"),
                        ) {
                            Icon(
                                imageVector = if (state.masterPasswordVisible) {
                                    MyKeePassIcons.EyeOff
                                } else {
                                    MyKeePassIcons.Eye
                                },
                                contentDescription = if (state.masterPasswordVisible) {
                                    "Hide master password"
                                } else {
                                    "Show master password"
                                },
                                tint = palette.textMuted,
                                modifier = Modifier.size(20.dp),
                            )
                        }
                    },
                    modifier = Modifier.testTag("master_password_input"),
                )

                if (supportsKeyfilePicker) {
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(
                                imageVector = MyKeePassIcons.Key,
                                contentDescription = null,
                                tint = if (state.selectedKeyfileTransfer != null) palette.accent else palette.textMuted,
                                modifier = Modifier.size(18.dp),
                            )
                            Text(
                                text = state.selectedKeyfileLabel ?: "Optional keyfile (XML v1/v2 or raw)",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (state.selectedKeyfileTransfer != null) palette.textPrimary else palette.textMuted,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        if (state.selectedKeyfileTransfer != null) {
                            SecondaryActionButton(
                                text = "Remove",
                                onClick = onClearKeyfile,
                                enabled = !state.isBusy,
                                modifier = Modifier.testTag("clear_keyfile_button"),
                            )
                        } else {
                            SecondaryActionButton(
                                text = "Attach Keyfile",
                                onClick = onSelectKeyfile,
                                enabled = state.enginePhase == EnginePhase.READY && !state.isBusy,
                                modifier = Modifier.testTag("attach_keyfile_button"),
                            )
                        }
                    }
                }

                Spacer(Modifier.height(20.dp))

                if (state.isBusy) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(palette.bgSubtle)
                            .border(1.dp, palette.border, RoundedCornerShape(8.dp))
                            .padding(horizontal = 16.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center,
                    ) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp,
                            color = palette.accent,
                        )
                        Spacer(Modifier.width(12.dp))
                        Text(
                            text = state.busyMessage ?: "Working...",
                            style = MaterialTheme.typography.labelLarge,
                            color = palette.textPrimary,
                        )
                    }
                } else {
                    PrimaryActionButton(
                        text = if (state.lockedMode == LockedMode.CREATE) "Create & Open Vault" else "Unlock Vault",
                        onClick = onSubmit,
                        enabled = state.enginePhase == EnginePhase.READY &&
                            state.selectedVaultHandle != null &&
                            (state.masterPasswordInput.isNotEmpty() || state.selectedKeyfileTransfer != null),
                        icon = MyKeePassIcons.Lock,
                        modifier = Modifier.fillMaxWidth().testTag("submit_locked_button"),
                    )
                }
            }

            // Engine readiness & protocol badge
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                MyKeePassPill(
                    text = when (state.enginePhase) {
                        EnginePhase.INITIALIZING -> "Starting Rust Engine..."
                        EnginePhase.READY -> "Protocol v${state.negotiatedVersion ?: 1} · Rust Ready"
                        EnginePhase.FAILED -> "Engine Error"
                    },
                    color = when (state.enginePhase) {
                        EnginePhase.INITIALIZING -> palette.info
                        EnginePhase.READY -> palette.success
                        EnginePhase.FAILED -> palette.danger
                    },
                )
                Text(
                    text = "M3 Vertical Slice",
                    style = MaterialTheme.typography.labelSmall,
                    color = palette.textMuted,
                )
            }
        }
    }
}

@Composable
private fun ModeSegmentButton(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val palette = LocalMyKeePassPalette.current
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(6.dp))
            .background(if (selected) palette.bgSurface else palette.bgSubtle)
            .then(
                if (selected) {
                    Modifier.border(1.dp, palette.accent.copy(alpha = 0.55f), RoundedCornerShape(6.dp))
                } else {
                    Modifier
                },
            )
            .semantics {
                this.selected = selected
            }
            .clickable(role = Role.Tab, onClick = onClick)
            .padding(vertical = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelLarge,
            color = if (selected) palette.accent else palette.textMuted,
        )
    }
}
