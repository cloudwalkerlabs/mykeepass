package com.cloudwalkerlabs.mykeepass.ui.icons

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.path
import androidx.compose.ui.unit.dp

/**
 * Lightweight, zero-dependency 24dp stroke icons shared across Desktop, Android, and iOS.
 */
object MyKeePassIcons {
    private val stroke = SolidColor(Color.Black)

    val ShieldLock: ImageVector by lazy {
        icon("ShieldLock") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(12f, 3f)
                lineTo(19.5f, 6f)
                verticalLineTo(11.5f)
                curveTo(19.5f, 16.4f, 16.3f, 20.1f, 12f, 21.5f)
                curveTo(7.7f, 20.1f, 4.5f, 16.4f, 4.5f, 11.5f)
                verticalLineTo(6f)
                close()
                // Keyhole dot + stem
                moveTo(12f, 10.5f)
                arcTo(1.5f, 1.5f, 0f, true, false, 12f, 13.5f)
                arcTo(1.5f, 1.5f, 0f, true, false, 12f, 10.5f)
                moveTo(12f, 13.5f)
                verticalLineTo(16f)
            }
        }
    }

    val Lock: ImageVector by lazy {
        icon("Lock") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(7f, 11f)
                horizontalLineTo(17f)
                arcTo(2f, 2f, 0f, false, true, 19f, 13f)
                verticalLineTo(19f)
                arcTo(2f, 2f, 0f, false, true, 17f, 21f)
                horizontalLineTo(7f)
                arcTo(2f, 2f, 0f, false, true, 5f, 19f)
                verticalLineTo(13f)
                arcTo(2f, 2f, 0f, false, true, 7f, 11f)
                close()
                moveTo(8.5f, 11f)
                verticalLineTo(7.5f)
                arcTo(3.5f, 3.5f, 0f, false, true, 15.5f, 7.5f)
                verticalLineTo(11f)
            }
        }
    }

    val Key: ImageVector by lazy {
        icon("Key") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(8f, 15f)
                arcTo(4f, 4f, 0f, true, true, 11.6f, 9.3f)
                lineTo(20f, 9.3f)
                verticalLineTo(12.3f)
                horizontalLineTo(17.5f)
                verticalLineTo(14.3f)
                horizontalLineTo(14.5f)
                verticalLineTo(12.3f)
                horizontalLineTo(11.6f)
                arcTo(4f, 4f, 0f, false, true, 8f, 15f)
                close()
            }
        }
    }

    val Search: ImageVector by lazy {
        icon("Search") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(11f, 4.5f)
                arcTo(6.5f, 6.5f, 0f, true, true, 11f, 17.5f)
                arcTo(6.5f, 6.5f, 0f, true, true, 11f, 4.5f)
                moveTo(16f, 16f)
                lineTo(20.5f, 20.5f)
            }
        }
    }

    val Eye: ImageVector by lazy {
        icon("Eye") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(2.5f, 12f)
                curveTo(4.5f, 7.8f, 8f, 6f, 12f, 6f)
                curveTo(16f, 6f, 19.5f, 7.8f, 21.5f, 12f)
                curveTo(19.5f, 16.2f, 16f, 18f, 12f, 18f)
                curveTo(8f, 18f, 4.5f, 16.2f, 2.5f, 12f)
                close()
                moveTo(12f, 9.5f)
                arcTo(2.5f, 2.5f, 0f, true, true, 12f, 14.5f)
                arcTo(2.5f, 2.5f, 0f, true, true, 12f, 9.5f)
            }
        }
    }

    val EyeOff: ImageVector by lazy {
        icon("EyeOff") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(3f, 3f)
                lineTo(21f, 21f)
                moveTo(10.5f, 6.2f)
                curveTo(11f, 6.1f, 11.5f, 6f, 12f, 6f)
                curveTo(16f, 6f, 19.5f, 7.8f, 21.5f, 12f)
                curveTo(20.6f, 13.8f, 19.3f, 15.2f, 17.8f, 16.2f)
                moveTo(6.3f, 7.8f)
                curveTo(4.7f, 8.9f, 3.4f, 10.3f, 2.5f, 12f)
                curveTo(4.5f, 16.2f, 8f, 18f, 12f, 18f)
                curveTo(13.4f, 18f, 14.7f, 17.7f, 15.9f, 17.1f)
            }
        }
    }

    val Edit: ImageVector by lazy {
        icon("Edit") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(4f, 20f)
                horizontalLineTo(8f)
                lineTo(19f, 9f)
                lineTo(15f, 5f)
                lineTo(4f, 16f)
                close()
                moveTo(13.5f, 6.5f)
                lineTo(17.5f, 10.5f)
            }
        }
    }

    val Save: ImageVector by lazy {
        icon("Save") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(5f, 4f)
                horizontalLineTo(16.5f)
                lineTo(20f, 7.5f)
                verticalLineTo(19f)
                arcTo(1f, 1f, 0f, false, true, 19f, 20f)
                horizontalLineTo(5f)
                arcTo(1f, 1f, 0f, false, true, 4f, 19f)
                verticalLineTo(5f)
                arcTo(1f, 1f, 0f, false, true, 5f, 4f)
                close()
                moveTo(8f, 4f)
                verticalLineTo(9f)
                horizontalLineTo(15f)
                verticalLineTo(4f)
                moveTo(8f, 20f)
                verticalLineTo(14f)
                horizontalLineTo(16f)
                verticalLineTo(20f)
            }
        }
    }

    val Close: ImageVector by lazy {
        icon("Close") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
            ) {
                moveTo(6f, 6f)
                lineTo(18f, 18f)
                moveTo(18f, 6f)
                lineTo(6f, 18f)
            }
        }
    }

    val ArrowBack: ImageVector by lazy {
        icon("ArrowBack") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(19f, 12f)
                horizontalLineTo(5f)
                moveTo(11f, 6f)
                lineTo(5f, 12f)
                lineTo(11f, 18f)
            }
        }
    }

    val FolderOpen: ImageVector by lazy {
        icon("FolderOpen") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(3.5f, 7f)
                arcTo(1.5f, 1.5f, 0f, false, true, 5f, 5.5f)
                horizontalLineTo(9.5f)
                lineTo(11.5f, 8f)
                horizontalLineTo(19f)
                arcTo(1.5f, 1.5f, 0f, false, true, 20.5f, 9.5f)
                verticalLineTo(17.5f)
                arcTo(1.5f, 1.5f, 0f, false, true, 19f, 19f)
                horizontalLineTo(5f)
                arcTo(1.5f, 1.5f, 0f, false, true, 3.5f, 17.5f)
                close()
            }
        }
    }

    val Sun: ImageVector by lazy {
        icon("Sun") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
            ) {
                moveTo(12f, 8f)
                arcTo(4f, 4f, 0f, true, true, 12f, 16f)
                arcTo(4f, 4f, 0f, true, true, 12f, 8f)
                moveTo(12f, 3f)
                verticalLineTo(5f)
                moveTo(12f, 19f)
                verticalLineTo(21f)
                moveTo(3f, 12f)
                horizontalLineTo(5f)
                moveTo(19f, 12f)
                horizontalLineTo(21f)
                moveTo(5.6f, 5.6f)
                lineTo(7f, 7f)
                moveTo(17f, 17f)
                lineTo(18.4f, 18.4f)
                moveTo(18.4f, 5.6f)
                lineTo(17f, 7f)
                moveTo(7f, 17f)
                lineTo(5.6f, 18.4f)
            }
        }
    }

    val Moon: ImageVector by lazy {
        icon("Moon") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(19.5f, 14.5f)
                arcTo(7.5f, 7.5f, 0f, true, true, 9.5f, 4.5f)
                arcTo(6f, 6f, 0f, false, false, 19.5f, 14.5f)
                close()
            }
        }
    }

    val Check: ImageVector by lazy {
        icon("Check") {
            path(
                stroke = stroke,
                strokeLineWidth = 2f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(5f, 12.5f)
                lineTo(9.5f, 17f)
                lineTo(19f, 7.5f)
            }
        }
    }

    val Warning: ImageVector by lazy {
        icon("Warning") {
            path(
                stroke = stroke,
                strokeLineWidth = 1.8f,
                strokeLineCap = StrokeCap.Round,
                strokeLineJoin = StrokeJoin.Round,
            ) {
                moveTo(12f, 4f)
                lineTo(21f, 19.5f)
                horizontalLineTo(3f)
                close()
                moveTo(12f, 10f)
                verticalLineTo(14f)
                moveTo(12f, 16.8f)
                verticalLineTo(17.2f)
            }
        }
    }

    private fun icon(
        name: String,
        block: ImageVector.Builder.() -> Unit,
    ): ImageVector = ImageVector.Builder(
        name = name,
        defaultWidth = 24.dp,
        defaultHeight = 24.dp,
        viewportWidth = 24f,
        viewportHeight = 24f,
    ).apply(block).build()
}
