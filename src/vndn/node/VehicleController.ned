//
// VeReMiVNDN - Vehicle Controller
// Application logic for Vehicle with VEINS integration
//

package veremivndn.vndn.node;

simple VehicleController
{
    parameters:
        @class(veremivndn::VehicleController);
        // Content production latency (assembly and signing) of the producer app.
        double producerDelay @unit(s) = default(0s);
        // Requests issued before this time are sent but not counted in the
        // consumer metrics (ISR, safety ISR, poisoned/stale deliveries), so
        // that every scenario is measured over the same attack window.
        double metricsStartTime @unit(s) = default(35s);
        // Suppression timer of a Content Store answer to an overheard Interest.
        double cacheAnswerDeferMax @unit(s) = default(2ms);

        string vehicleId;
        bool isContentProducer;
        string producedPrefixes;
        double beaconInterval @unit(s);

        // ---- VeReMiVNDN-EXE content model and forwarding role ----
        //
        // The published scenario gave every request a globally unique name and
        // let only producers act on overheard Interests. Both choices make the
        // caching and forwarding planes unobservable: a Content Store can never
        // hit, so cache pollution and cache-timing side channels have nothing to
        // perturb, and a gray hole has nothing to drop. The parameters below
        // restore a realistic content catalogue and an explicit relay role.

        // Vehicles relay overheard Interests for other nodes. Without this, a
        // Selective Forwarding attacker is never on anybody's forwarding path.
        bool isForwarder = default(false);
        // On-off content-integrity adversary (0 = continuous)
        double onOffPeriod @unit(s) = default(0s);
        double onOffDuty = default(1.0);

        // Shared content catalogue. Consumers draw names from a Zipf-popular
        // catalogue so that repeat requests are possible and the Content Store
        // can actually serve them.
        int    catalogSize        = default(200);
        double catalogZipfAlpha   = default(0.9);
        // Fraction of requests that use a globally unique name. These are the
        // safety events that are genuinely one-off, and they keep the Interest
        // Satisfaction Ratio honest by guaranteeing some non-cacheable demand.
        double uniqueNameFraction = default(0.25);
        // Maximum relay hops for an overheard Interest (broadcast-storm guard).
        int    maxRelayHops       = default(3);
        // Consumer-side validity rule. true (TRIDENT default): only RSU-signed
        // Data counts as a satisfaction. false: any Data whose signature verifies
        // against its stated signer counts, which is the NDN rule and lets honest
        // vehicle producers satisfy consumers outside RSU coverage.
        bool   validDataRequiresRsuSigner = default(true);

        // ---- TrustNet position-falsification (VeReMi taxonomy) ----
        // posAttackType: 0 benign, 1 ConstantPosition, 2 ConstantOffset,
        //                4 RandomPosition, 8 RandomOffset, 16 EventualStop.
        // posAttackerDensity: fraction of vehicles (by index) that become
        //                attackers of posAttackType in this run.
        // ---- VeReMiVNDN v1.1 (defaults keep the earlier behaviour) -------
        bool   v11ControlPlane = default(false);    // prefix announcements and designated next hop
        string channelModel = default("unitdisk");  // "unitdisk" or "loadaware"
        bool   answerUnknownNames = default(true);  // false: a producer serves only names that exist
        double advInterval @unit(s) = default(2s);  // producer announcement period
        double advLifetime @unit(s) = default(5s);  // lifetime carried by an announcement
        int    advTtl = default(2);                 // re-advertisement hops
        string nodeViewFile = default("");          // per-run node-view CSV ("" = off)
        string nodeManifestFile = default("");      // per-run node manifest CSV ("" = off)
        double nodeViewStart @unit(s) = default(0s);
        int posAttackType = default(0);
        double posAttackerDensity = default(0.0);

        @display("i=block/app");

        // Signal declarations
        @signal[positionUpdate](type=double);
        @signal[speedChange](type=double);
        @signal[laneChange](type=long);
        @signal[neighborDiscovered](type=long);

        // Statistics
        @statistic[positionUpdate](source=positionUpdate; record=vector,stats);
        @statistic[speedChange](source=speedChange; record=vector,stats);
        @statistic[laneChange](source=laneChange; record=count);
        @statistic[neighborDiscovered](source=neighborDiscovered; record=count);

    gates:
        // NDN application face (face 0): controller <-> ndnNode through attackModule.
        // The consumer app injects Interests here and receives satisfying Data here;
        // a producer/attacker receives Interests here and emits (possibly poisoned)
        // Data here, so the attackModule transforms it at packet level.
        input ndnIn;
        output ndnOut;

        // NDN wire face (face 1): the broadcast-medium side of the stack.
        // wireOut lifts frames received over the air into the local forwarder;
        // wireIn carries frames the forwarder dispatches toward the medium, which
        // the controller then broadcasts to neighbours.
        input wireIn;
        output wireOut;

        // VEINS NIC layer gates (loose for NR-only vehicles)
        input lowerLayerIn @loose;
        output lowerLayerOut @loose;
        input lowerControlIn @loose;
        output lowerControlOut @loose;

        // Over-the-air broadcast medium: sendDirect frames from neighbours.
        input directIn @directIn;
}
