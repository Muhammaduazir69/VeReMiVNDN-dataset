//
// VeReMiVNDN v1.1 - NED functions
//
#include <omnetpp.h>
#include "V11Common.h"

using namespace omnetpp;

namespace veremivndn {

// vndnHash(index, seed, salt): deterministic uniform draw in [0,1).
// Used in ini files so that attacker and role assignment depend on the
// vehicle index only through a hash, never on its entry order.
static cNEDValue nedf_vndnHash(cComponent *context, cNEDValue argv[], int argc)
{
    return v11HashUniform((long)argv[0].intValue(), (long)argv[1].intValue(),
                          (long)argv[2].intValue());
}

Define_NED_Function2(nedf_vndnHash,
    "double vndnHash(int index, int seed, int salt)",
    "random/discrete",
    "Deterministic uniform draw in [0,1) from (index, seed, salt).");

} // namespace veremivndn
