//
// VeReMiVNDN - ML Evasion Attack NED Definition
//

package veremivndn.attacks.crosslayer;

import veremivndn.attacks.AttackModule;

simple MLEvasion extends AttackModule
{
    parameters:
        @class(veremivndn::MLEvasion);
        @display("i=block/cogwheel");

        @signal[mlEvasionSurrogate](type=double);
        @statistic[mlEvasionSurrogate](title="Surrogate detection score"; record=vector,mean,last);
        @signal[mlEvasionRate](type=double);
        @statistic[mlEvasionRate](title="Shaped Interest rate"; record=vector,mean,last);
        @signal[mlEvasionRho](type=double);
        @statistic[mlEvasionRho](title="Camouflage fraction"; record=vector,mean,last);
        @signal[mlEvasionCv](type=double);
        @statistic[mlEvasionCv](title="Inter-arrival CV"; record=vector,mean,last);
}
