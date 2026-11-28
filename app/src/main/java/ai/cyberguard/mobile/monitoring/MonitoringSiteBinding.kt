package ai.cyberguard.mobile.monitoring

import android.content.Context
import ai.cyberguard.mobile.data.SiteProfileIds

/**
 * Records which site background monitoring is bound to. The binding is
 * written when a monitoring mode is enabled and cleared when it is disabled,
 * so a background scan can never write evidence into a site the operator did
 * not configure. Until site switching is exposed, an absent binding resolves
 * to the legacy site so existing installations keep their evidence in one
 * place; once switching lands, monitoring must pause when no valid bound
 * site exists.
 */
class MonitoringSiteBinding(context: Context) {
    private val prefs = context.getSharedPreferences("cg_local_events", Context.MODE_PRIVATE)

    fun bind(siteId: Long) = prefs.edit().putLong(KEY_BOUND_SITE, siteId).apply()

    fun clear() = prefs.edit().remove(KEY_BOUND_SITE).apply()

    fun boundSiteId(): Long = resolve(
        if (prefs.contains(KEY_BOUND_SITE)) prefs.getLong(KEY_BOUND_SITE, 0L) else null
    )

    companion object {
        private const val KEY_BOUND_SITE = "monitoring_bound_site_id"

        /** An absent or invalid binding resolves to the legacy pre-multi-site bucket. */
        fun resolve(stored: Long?): Long = stored?.takeIf { it > 0 } ?: SiteProfileIds.LEGACY
    }
}
