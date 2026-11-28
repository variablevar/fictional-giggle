package ai.cyberguard.mobile.security

/**
 * Translates recorded discovery evidence into plain business language.
 * Every statement stays strictly within what the evidence supports.
 */
object PlainEnglishPresenter {

    fun resultsSummary(results: DiscoveryResults): String {
        val found = results.endpoints.size
        if (!results.coverageComplete) {
            return "The check did not finish, so these results are partial." +
                if (found > 0) " So far, " + found + " device(s) answered on your network." else ""
        }
        return when {
            found == 0 ->
                "Nothing answered our checks on your network. That does not prove the network is empty — devices that ignore these checks stay invisible."
            found == 1 -> "1 device answered on your network."
            else -> "$found devices answered on your network."
        }
    }

    fun changesSummary(results: DiscoveryResults): String? {
        val parts = mutableListOf<String>()
        if (results.newlyObservedCount > 0) {
            parts += results.newlyObservedCount.toString() + " new since your last comparable check"
        }
        val needingNaming = results.endpoints.count { it.ownership == OwnershipReviewState.REVIEW_REQUIRED }
        if (needingNaming > 0) {
            parts += needingNaming.toString() + " still need naming so you know what they are"
        }
        return parts.takeIf { it.isNotEmpty() }?.joinToString(" · ")?.plus(".")
    }

    fun coverageNote(results: DiscoveryResults): String = when {
        !results.coverageComplete ->
            "This check stopped early — treat these results as partial."
        results.enumerationTruncated && results.authorisedRangeAddresses != null ->
            "We checked the first " + results.candidates + " of " + results.authorisedRangeAddresses +
                " possible addresses on this network. Devices outside that set were not checked."
        else ->
            "We checked " + results.candidates + " addresses on your network."
    }

    /** Plain-English consent for an authorised check. Authorisation stays explicit. */
    fun consentText(networkName: String?, scope: String, clientSiteName: String? = null): String =
        (clientSiteName?.trim()?.takeIf { it.isNotEmpty() }?.let { "For '$it', " } ?: "") +
            "CyberGuard will check only $scope on " + (networkName?.let { "'$it'" } ?: "this network") +
            " for common, harmless service responses. Only continue on a network you own or manage. " +
            "No content is read and nothing leaves this phone."

    fun scanCompletionLine(checked: Int, answered: Int, newDevices: Int, needNaming: Int): String {
        val base = "Checked $checked addresses: $answered device(s) answered"
        val extras = mutableListOf<String>()
        if (newDevices > 0) extras += "$newDevices new"
        if (needNaming > 0) extras += "$needNaming to name"
        return if (extras.isEmpty()) "$base." else base + " — " + extras.joinToString(", ") + "."
    }
}
