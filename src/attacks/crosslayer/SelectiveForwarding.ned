package veremivndn.attacks.crosslayer;

import veremivndn.attacks.AttackModule;

simple SelectiveForwarding extends AttackModule
{
    parameters:
        @class(veremivndn::SelectiveForwarding);
        @display("i=block/control");

        @signal[packetDropped](type=long);
        @signal[grayHoleActive](type=long);

        @statistic[packetDropped](title="Packets Dropped"; record=count,vector);
        @statistic[grayHoleActive](title="Gray Hole Active"; record=vector);
}
