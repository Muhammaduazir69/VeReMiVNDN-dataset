//
// VeReMiVNDN - RSU Controller
// Application logic for RSU with network integration
//

package veremivndn.vndn.node;

simple RSUController
{
    parameters:
        @class(veremivndn::RSUController);
        // Content production latency (assembly and signing) of the producer app.
        double producerDelay @unit(s) = default(0s);
        // ---- VeReMiVNDN v1.1 (defaults keep the earlier behaviour) ----
        bool   v11ControlPlane = default(false);
        string channelModel = default("unitdisk");
        bool   answerUnknownNames = default(true);
        int    catalogSize = default(200);
        double advInterval @unit(s) = default(1s);
        double advLifetime @unit(s) = default(3.5s);
        int    advTtl = default(3);

        string producedPrefixes;
        double contentUpdateInterval @unit(s);
        double announceInterval @unit(s);

        @display("i=block/app");

    gates:
        // NDN application face (face 0): controller <-> ndnNode (producer app).
        input ndnIn;
        output ndnOut;

        // NDN wire face (face 1): broadcast-medium side of the forwarder.
        input wireIn;
        output wireOut;

        // VEINS NIC layer gates
        input lowerLayerIn;
        output lowerLayerOut;
        input lowerControlIn;
        output lowerControlOut;

        // Over-the-air broadcast medium: sendDirect frames from neighbours.
        input directIn @directIn;
}
