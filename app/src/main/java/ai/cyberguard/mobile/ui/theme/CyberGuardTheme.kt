package ai.cyberguard.mobile.ui.theme

import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

// Calm graphite surfaces keep attention on the operator's next decision.
val Navy = Color(0xFF0A0D12)
val Surface = Color(0xFF121823)
val Elevated = Color(0xFF1A2331)
val Border = Color(0xFF2A3748)
val Cyan = Color(0xFF75D7F7)
val SecurityGreen = Color(0xFF71D9B9)
val Amber = Color(0xFFF2B66D)
val Critical = Color(0xFFFF8E96)
val Purple = Color(0xFFB8A0FF)
val PrimaryText = Color(0xFFF7F9FC)
val SecondaryText = Color(0xFFAAB7C8)

object CyberGuardSpacing {
    val xxs = 4.dp
    val xs = 8.dp
    val sm = 12.dp
    val md = 16.dp
    val lg = 24.dp
    val xl = 32.dp
    val screen = 20.dp
    val card = 16.dp
    val radius = 24.dp
    val smallRadius = 16.dp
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

private val CyberGuardShapes = Shapes(
    extraSmall = RoundedCornerShape(10.dp),
    small = RoundedCornerShape(14.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(30.dp)
)

private val darkScheme = darkColorScheme(
    primary = Cyan, onPrimary = Navy, secondary = SecurityGreen, tertiary = Purple,
    background = Navy, onBackground = PrimaryText, surface = Surface, onSurface = PrimaryText,
    surfaceVariant = Elevated, onSurfaceVariant = SecondaryText, outline = Border,
    error = Critical, onError = Navy
)

@Composable fun CyberGuardTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkScheme,
        typography = CyberGuardTypography,
        shapes = CyberGuardShapes,
        content = content
    )
}