//
// TRIDENT-VNDN - RSU-side shared trust table and receiver-side gate.
// One instance per network ("trustRegistry"). defenseMode selects the arm:
//   none      : no response (undefended network)
//   trident   : trust ODE + trust-weighted admission (P1) + trust-gated cache
//               admission and purge (P2) + reversible hysteresis quarantine (P3)
//   block     : detect-and-block, permanent isolation once belief >= blockThreshold
//   ratelimit : per-neighbour token-bucket rate limit on Data (Poseidon-style)
//   ikb       : every forwarder verifies Data before it may satisfy a PIT entry (IKB)
//   vbc       : the consumer verifies replies to its own requests before they consume its PIT entry
//
package veremivndn.trident;

simple TrustRegistry
{
    parameters:
        @class(veremivndn::TrustRegistry);
        string defenseMode = default("none");
        bool prongForward = default(true);
        bool prongCache = default(true);
        bool prongQuarantine = default(true);
        double gammaTrust = default(2.0);
        double tauCache = default(0.70);
        double evidenceSampling = default(0.10);
        double forgetTau @unit(s) = default(10s);
        double verifyCapacity = default(0);      // verifications/s per vehicle, 0 = unlimited
        double rateLimit = default(5.0);         // Data frames/s per neighbour
        double rateBurst = default(10.0);
        double blockThreshold = default(0.5);
        double blockExpiry @unit(s) = default(0s);   // 0 = permanent isolation
        double falseAlarmRate = default(0);      // false-alarm episodes per benign vehicle per s
        double falseAlarmMeanDuration @unit(s) = default(8s);
        double falseAlarmBelief = default(0.9);
        bool ikbFailClosed = default(false);
        // legacy display thresholds
        double tauQuarantine = default(0.40);
        double tauReinstate  = default(0.55);
        @signal[activeQuarantines](type=long);
        @statistic[activeQuarantines](record=vector,max,timeavg);
        @display("i=block/table2,#cc8800");
}
