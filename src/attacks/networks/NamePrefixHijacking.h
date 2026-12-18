//
// VeReMiVNDN v1.1 - Name Prefix Hijacking
//
// An insider advertises, in signed prefix announcements, name prefixes it
// does not serve, with an understated cost so that neighbours prefer it as
// the next hop. Interests that neighbours then designate to it are dropped
// (black hole) or answered with forged Data (man in the middle).
//
// v1.0.0 sent the advertisement as a plain cMessage that the forwarder
// deleted as an unknown packet type, so no neighbour FIB ever changed and the
// attack had no effect (independent evaluation, Reddy and Karri, Nov 2026).
// Here the advertisement is a PrefixAnnouncement broadcast on the air, and a
// neighbour installs it exactly as it installs an honest one.
//
#ifndef __VEREMIVNDN_NAMEPREFIXHIJACKING_H
#define __VEREMIVNDN_NAMEPREFIXHIJACKING_H

#include "../AttackBase.h"
#include <string>

namespace veremivndn {

class VehicleController;

class NamePrefixHijacking : public AttackBase
{
  private:
    std::string prefixes = "/safety,/traffic,/info,/content";
    double advertisementRate = 2.0;     // forged announcements per second
    int advertisedCost = -1;            // understated cost (honest origins use 0)
    double routeLifetime = 5.0;
    int ttl = 2;
    bool mitm = false;                  // false: black hole; true: forged Data
    cMessage *advTimer = nullptr;
    int seq = 0;
    long announcements = 0, designatedSeen = 0, dropped = 0, forgedData = 0;
    VehicleController *ctl();

  protected:
    virtual void initialize(int stage) override;
    virtual void handleMessage(cMessage *msg) override;
    virtual void finish() override;
    virtual void startAttack() override;
    virtual void stopAttack() override;
    virtual void executeAttack() override {}
    virtual cMessage *manipulatePacket(cMessage *msg) override { return msg; }

  public:
    virtual ~NamePrefixHijacking();
    // Called by the host controller for an Interest that names this node as
    // the next hop. Returns true when the attack consumed the Interest.
    bool interceptDesignated(InterestPacket *interest);
};

} // namespace veremivndn

#endif
