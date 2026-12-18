//
// VeReMiVNDN - RSU Controller Header
// Controls RSU behavior, content generation, and announcements with network integration
//

#ifndef __VEREMIVNDN_RSUCONTROLLER_H
#define __VEREMIVNDN_RSUCONTROLLER_H

#include <omnetpp.h>
#include "../../ndn/packets/NdnPackets_m.h"
#include "../../ndn/core/NdnControlMessages_m.h"
#include <vector>
#include "DataOnAir.h"
#include "../v11/V11Common.h"
#include <string>

using namespace omnetpp;

namespace veremivndn {

class RSUController : public cSimpleModule {
protected:
    // RSU identity
    std::string rsuId;
    int rsuIndex;
    int beaconSeq = 0;
    long framesLostToJamming = 0;
    double producerDelay = 0.0;
    // ---- VeReMiVNDN v1.1 (off by default) ----
    bool v11ControlPlane = false, v11Channel = false, answerUnknownNames = true;
    int v11CatalogSize = 200, advTtl = 3, advSeq = 0;
    double advInterval = 1.0, advLifetime = 3.5;
    cMessage *advTimer = nullptr;
    long annOriginated = 0, framesLostChannel = 0;
    DataOnAir dataOnAir;          // last time Data for a name was heard or sent
    cModule *localCs = nullptr;
    std::vector<std::string> producedPrefixes;

    // Timers
    cMessage *contentTimer;
    simtime_t contentInterval;
    cMessage *announceTimer;
    simtime_t announceInterval;

    // Counters
    int contentCounter;
    int packetsSent;
    int packetsReceived;

    // Gate IDs
    int ndnInGate;
    int ndnOutGate;
    int wireInGate;
    int wireOutGate;
    int lowerLayerInGate;
    int lowerLayerOutGate;
    int lowerControlInGate;
    int lowerControlOutGate;
    int directInGate;

protected:
    virtual void initialize() override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void refreshDisplay() const override;
    virtual void finish() override;

    // Message handlers
    virtual void handleSelfMessage(cMessage *msg);
    virtual void handleNDNMessage(cMessage *msg);
    virtual void handleLowerLayerMessage(cMessage *msg);
    virtual void handleLowerControlMessage(cMessage *msg);

    // RSU operations
    virtual void generateContent();
    virtual void announcePrefix();
    virtual void sendToNDN(cPacket *pkt);
    virtual void processNDNPacket(cPacket *pkt);

    // Network operations
    virtual void sendToLowerLayer(cPacket *pkt);
    virtual void processWirelessPacket(cPacket *pkt);
    virtual void deliverToNeighbors(cPacket *pkt, double delaySec = 0.0);

public:
    RSUController();
    virtual ~RSUController();
};

Define_Module(RSUController);

} // namespace veremivndn

#endif
