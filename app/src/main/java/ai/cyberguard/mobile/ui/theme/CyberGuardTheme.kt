package ai.cyberguard.mobile.ui.theme

import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val Navy = Color(0xFF0B101B)
val Surface = Color(0xFF151F30)
val Elevated = Color(0xFF1C2A3D)
val Border = Color(0xFF263349)
val Cyan = Color(0xFF60C9EF)
val SecurityGreen = Color(0xFF61D9B8)
val Amber = Color(0xFFF4B873)
val Critical = Color(0xFFF08088)
val Purple = Color(0xFFAE91FF)
val PrimaryText = Color(0xFFF4F7FC)
val SecondaryText = Color(0xFF9CAFC4)

object CyberGuardSpacing {
    val xxs = 4.dp
    val xs = 8.dp
    val sm = 12.dp
    val md = 16.dp
    val lg = 24.dp
    val xl = 32.dp
    val screen = 20.dp
    val card = 16.dp
    val radius = 20.dp
    val smallRadius = 14.dp
    val icon = 20.dp
    val touchTarget = 48.dp
}

private val BodyFont = FontFamily.SansSerif
private val DisplayFont = FontFamily.SansSerif
val TechnicalFont = FontFamily.Monospace

val CyberGuardTypography = Typography(
    displaySmall = TextStyle(fontFamily = DisplayFont, fontWeight = FontWeight.Bold, fontSize = 30.sp, lineHeight = 36.sp, letterSpacing = (-0.4).sp),
    headlineSmall = TextStyle(fontFamily = DisplayFont, fontWeight = FontWeight.Bold, fontSize = 24.sp, lineHeight = 30.sp),
    titleLarge = TextStyle(fontFamily = DisplayFont, fontWeight = FontWeight.Bold, fontSize = 20.sp, lineHeight = 26.sp),
    titleMedium = TextStyle(fontFamily = DisplayFont, fontWeight = FontWeight.SemiBold, fontSize = 18.sp, lineHeight = 24.sp),
    titleSmall = TextStyle(fontFamily = DisplayFont, fontWeight = FontWeight.SemiBold, fontSize = 15.sp, lineHeight = 20.sp),
    bodyLarge = TextStyle(fontFamily = BodyFont, fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 21.sp),
    bodyMedium = TextStyle(fontFamily = BodyFont, fontWeight = FontWeight.Normal, fontSize = 14.sp, lineHeight = 20.sp),
    bodySmall = TextStyle(fontFamily = BodyFont, fontWeight = FontWeight.Normal, fontSize = 12.sp, lineHeight = 17.sp),
    labelLarge = TextStyle(fontFamily = BodyFont, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, lineHeight = 20.sp),
    labelMedium = TextStyle(fontFamily = BodyFont, fontWeight = FontWeight.Medium, fontSize = 12.sp, lineHeight = 16.sp),
    labelSmall = TextStyle(fontFamily = BodyFont, fontWeight = FontWeight.SemiBold, fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = 0.4.sp)
)

private val darkScheme = darkColorScheme(
    primary = Cyan, onPrimary = Navy, secondary = SecurityGreen, tertiary = Purple,
    background = Navy, onBackground = PrimaryText, surface = Surface, onSurface = PrimaryText,
    surfaceVariant = Elevated, onSurfaceVariant = SecondaryText, outline = Border,
    error = Critical, onError = Navy
)

@Composable fun CyberGuardTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = darkScheme, typography = CyberGuardTypography, content = content)
}