using System;
using System.Collections.Generic;

namespace Sentomaru.Hybrid
{
    /// <summary>
    /// The <c>summary</c> argument of <c>txConfirmAndSign</c> for the payment (the summary with an amount, the one without <c>kind</c>). The two
    /// summaries without an amount are <see cref="OperationSummary.ToArgument"/>. Only the shape of the argument is made here: the formats, the
    /// canonical bytes and the screen are the native core's, which refuses a bad one as <c>Transaction:INVALID_SUMMARY</c> before anything is shown.
    /// The values are personal data: never logged.
    /// </summary>
    public static class TransactionSummaryArguments
    {
        public static IReadOnlyDictionary<string, string> Payment(string amount, string currency, string recipientName, string recipientKey, string? recipientInstitution = null)
        {
            var map = new Dictionary<string, string>
            {
                ["amount"] = amount ?? throw new ArgumentNullException(nameof(amount)),
                ["currency"] = currency ?? throw new ArgumentNullException(nameof(currency)),
                ["recipientName"] = recipientName ?? throw new ArgumentNullException(nameof(recipientName)),
                ["recipientKey"] = recipientKey ?? throw new ArgumentNullException(nameof(recipientKey)),
            };
            if (recipientInstitution != null) map["recipientInstitution"] = recipientInstitution;
            return map;
        }
    }
}
