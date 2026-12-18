//
// VeReMiVNDN - Content Store NED Definition
//

package veremivndn.ndn.tables;

simple CS
{
    parameters:
        @class(veremivndn::CS);
        int maxSize = default(100);  // MB
        // Packet-count capacity, as NFD sizes its Content Store (cs_max_packets).
        // 0 disables the count limit and leaves only the byte limit. A byte limit
        // alone is meaningless at this content size: 100 MB of 256-byte objects
        // is ~400k entries, which no 300 s run can fill, so nothing is ever
        // evicted and cache pollution cannot take effect.
        int maxEntries = default(0);
        bool enabled = default(true);
        string replacementPolicy = default("LRU");  // LRU, LFU, FIFO
        double cleanupInterval @unit(s) = default(5s);

        @signal[csSize](type=long);
        @signal[csHit](type=long);
        @signal[csMiss](type=long);
        @signal[csHitRatio](type=double);

        @statistic[csSize](record=vector,stats);
        @statistic[csHit](record=count,sum);
        @statistic[csMiss](record=count,sum);
        @statistic[csHitRatio](record=vector,stats);

        // DP-IDS monitoring signals
        @signal[csInsertionEvent](type=long);
        @signal[csEvictionEvent](type=long);

        @statistic[csInsertionEvent](record=count,vector);
        @statistic[csEvictionEvent](record=count,vector);

        @display("i=block/cache");

    gates:
        input in @loose;
        output out @loose;
        input processorIn @loose;   // Control messages from NDNProcessor
        output processorOut @loose;  // Responses to NDNProcessor
}
