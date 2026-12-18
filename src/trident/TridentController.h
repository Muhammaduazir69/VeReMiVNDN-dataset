//
// TRIDENT-VNDN - Closed-loop trust controller at the RSU edge (header)
//
#ifndef __VEREMIVNDN_TRIDENTCONTROLLER_H
#define __VEREMIVNDN_TRIDENTCONTROLLER_H

#include <omnetpp.h>
#include <map>
#include <set>
#include <string>

using namespace omnetpp;

namespace veremivndn {

class TrustRegistry;

struct TrustState {
    double    trust        = 1.0;   // T_n(t)
    double    belief       = 0.0;   // b_n(t)
    bool      quarantined  = false;
    simtime_t lowTrustSince = -1;
    bool      everQuarantined = false;
    long      quarantineCount = 0;
    long      reinstateCount  = 0;
    simtime_t firstQuarantineAt = -1;
    double    quarantinedSeconds = 0; // time spent isolated
    double    lowTrustSeconds = 0;    // benign: time with T < tau_R (P1 throttles its Data)
};

class TridentController : public cSimpleModule
{
  public:
    TridentController() {}
    virtual ~TridentController();

  protected:
    virtual void initialize(int stage) override;
    virtual int  numInitStages() const override { return 3; }
    virtual void handleMessage(cMessage *msg) override;
    virtual void refreshDisplay() const override;
    virtual void finish() override;

    void controlStep();
    void purgeCaches(const std::string &vid);

  private:
    simtime_t controlInterval;
    double alpha, beta;
    double tauQuarantine, tauReinstate, tauEvidence;
    simtime_t windowQuarantine;
    bool enableMitigation;

    TrustRegistry *registry = nullptr;
    cMessage *controlTimer = nullptr;

    std::map<std::string, TrustState> states;
    std::set<std::string> attackers;        // carries an attack module (ground truth)
    std::set<std::string> integrityAttackers; // emits invalid Data (poison/impersonate/forge)

    int currentQuarantined = 0;
    double minTrustThisCycle = 1.0;

    simsignal_t trustMinSig = -1;
    simsignal_t activeQuarantinesSig = -1;
    simsignal_t collateralIsolatedSig = -1;
};

} // namespace veremivndn

#endif
