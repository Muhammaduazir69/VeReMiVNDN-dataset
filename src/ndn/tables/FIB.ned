//
// VeReMiVNDN - FIB NED Definition
//

package veremivndn.ndn.tables;

simple FIB
{
    parameters:
        @class(veremivndn::FIB);
        int maxSize = default(500);                     // Maximum FIB entries
        bool enableDynamicRouting = default(true);       // Enable dynamic routing
        double entryLifetime @unit(s) = default(0s);     // Entry lifetime (0 = infinite)
        double cleanupInterval @unit(s) = default(5s);   // Cleanup interval
        // Comma-separated prefixes that only RSUs produce; a producing vehicle
        // does not route them to its application face.
        string rsuOnlyPrefixes = default("");
        // VeReMiVNDN v1.1: capacity of the announcement-learned route table.
        int maxLearnedRoutes = default(200);

        // Statistics
        @signal[fibSize](type=long);
        @signal[fibLookup](type=long);
        @signal[fibUpdate](type=long);

        @statistic[fibSize](record=vector,stats);
        @statistic[fibLookup](record=count,sum);
        @statistic[fibUpdate](record=count,sum);

        // DP-IDS monitoring signals
        @signal[fibRouteAddEvent](type=long);
        @signal[fibRouteRemoveEvent](type=long);

        @statistic[fibRouteAddEvent](record=count,vector);
        @statistic[fibRouteRemoveEvent](record=count,vector);

        @display("i=block/table2");

    gates:
        input in @loose;
        output out @loose;
        input processorIn @loose;   // Control messages from NDNProcessor
        output processorOut @loose;  // Responses to NDNProcessor
}
