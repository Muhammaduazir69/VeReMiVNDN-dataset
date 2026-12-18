#
# OMNeT++/OMNEST Makefile for VeReMiVNDN
#
# This file was generated with the command:
#  opp_makemake -f --deep -o VeReMiVNDN -O out -KINET4_5_PROJ=../inet4.5 -KVEINS_PROJ=../veins -KVEINS_INET_PROJ=../veins_inet -KSIMU5G_PROJ=../simu5g -DINET_IMPORT -DVEINS_IMPORT -DVEINS_INET_IMPORT -L$$\(INET4_5_PROJ\)/src -L$$\(VEINS_PROJ\)/src -L$$\(VEINS_INET_PROJ\)/src -L$$\(SIMU5G_PROJ\)/src -lINET$$\(D\) -lveins$$\(D\) -lveins_inet$$\(D\) -lsimu5g$$\(D\)
#

# Name of target to be created (-o option)
TARGET_DIR = .
TARGET_NAME = VeReMiVNDN$(D)
TARGET = $(TARGET_NAME)$(EXE_SUFFIX)
TARGET_IMPLIB = $(TARGET_NAME)$(IMPLIB_SUFFIX)
TARGET_IMPDEF = $(TARGET_NAME)$(IMPDEF_SUFFIX)
TARGET_FILES = $(TARGET_DIR)/$(TARGET)

# User interface (uncomment one) (-u option)
USERIF_LIBS = $(ALL_ENV_LIBS) # that is, $(QTENV_LIBS) $(CMDENV_LIBS)
#USERIF_LIBS = $(CMDENV_LIBS)
#USERIF_LIBS = $(QTENV_LIBS)

# ---- LibTorch (optional) --------------------------------------------------
# Set TORCH_HOME to a libtorch distribution to compile the MI-IDS TorchScript
# inference path. Without it the module falls back to an untrained analytical
# scorer, which detects nothing; the campaign in the paper is run with it set.
# The PyTorch pip wheel ships the C++ headers and shared objects, so
#   TORCH_HOME=$(python3 -c "import torch,os;print(os.path.dirname(torch.__file__))")
# is enough. opp_makemake regenerates this file, so re-apply this block after
# any regeneration.
TORCH_HOME ?= $(shell python3 -c "import torch,os;print(os.path.dirname(torch.__file__))" 2>/dev/null)
ifneq ($(wildcard $(TORCH_HOME)/include/torch/script.h),)
  TORCH_CFLAGS = -DHAVE_LIBTORCH -I$(TORCH_HOME)/include -I$(TORCH_HOME)/include/torch/csrc/api/include
  TORCH_LIBS   = -L$(TORCH_HOME)/lib -ltorch -ltorch_cpu -lc10 -Wl,-rpath,$(TORCH_HOME)/lib
else
  TORCH_CFLAGS =
  TORCH_LIBS   =
endif

# C++ include paths (with -I)
INCLUDE_PATH = $(TORCH_CFLAGS)

# Additional object and library files to link with
EXTRA_OBJS =

# Additional libraries (-L, -l options)
LIBS = $(LDFLAG_LIBPATH)$(INET4_5_PROJ)/src $(LDFLAG_LIBPATH)$(VEINS_PROJ)/src $(LDFLAG_LIBPATH)$(VEINS_INET_PROJ)/src $(LDFLAG_LIBPATH)$(SIMU5G_PROJ)/src  -lINET$(D) -lveins$(D) -lveins_inet$(D) -lsimu5g$(D) $(TORCH_LIBS)

# Output directory
PROJECT_OUTPUT_DIR = out
PROJECTRELATIVE_PATH =
O = $(PROJECT_OUTPUT_DIR)/$(CONFIGNAME)/$(PROJECTRELATIVE_PATH)

# Object files for local .cc, .msg and .sm files
OBJS = \
    $O/src/attacks/AttackBase.o \
    $O/src/attacks/caching/CachePartitioning.o \
    $O/src/attacks/caching/CachePollution.o \
    $O/src/attacks/caching/CachePrivacyLeakage.o \
    $O/src/attacks/crosslayer/MLEvasion.o \
    $O/src/attacks/crosslayer/RadioJamming.o \
    $O/src/attacks/crosslayer/SelectiveForwarding.o \
    $O/src/attacks/data/CacheInvalidation.o \
    $O/src/attacks/data/ContentPoisoning.o \
    $O/src/attacks/data/ProducerImpersonation.o \
    $O/src/attacks/data/ReplayAttack.o \
    $O/src/attacks/forwarding/CSPoisoningAttack.o \
    $O/src/attacks/forwarding/FIBHijackingAttack.o \
    $O/src/attacks/forwarding/PITFloodingAttack.o \
    $O/src/attacks/networks/InterestAggregation.o \
    $O/src/attacks/networks/InterestFlooding.o \
    $O/src/attacks/networks/NamePrefixHijacking.o \
    $O/src/attacks/networks/RoutingInfoFlood.o \
    $O/src/attacks/privacy/CacheTimingAttack.o \
    $O/src/attacks/privacy/NameEnumeration.o \
    $O/src/attacks/privacy/PrivacyDeanonymization.o \
    $O/src/attacks/trust/Collusion.o \
    $O/src/attacks/trust/SignatureForgery.o \
    $O/src/attacks/trust/SybilAmplification.o \
    $O/src/dpids/controller/DPIDSController.o \
    $O/src/dpids/detectors/BehaviouralDetector.o \
    $O/src/dpids/detectors/ForwardingPlaneDetector.o \
    $O/src/dpids/detectors/SimplifiedIsolationForest.o \
    $O/src/dpids/detectors/SimplifiedLSTM.o \
    $O/src/dpids/evaluation/DPIDSMetrics.o \
    $O/src/dpids/features/ForwardingPlaneFeatureExtractor.o \
    $O/src/dpids/fusion/DSFusionEngine.o \
    $O/src/dpids/miids/MIIDSModule.o \
    $O/src/dpids/strategy/AdaptiveForwardingStrategy.o \
    $O/src/ids/collection/TrustNetCollector.o \
    $O/src/ids/detection/IDSModule.o \
    $O/src/ids/features/FeatureExtractor.o \
    $O/src/ids/logging/DataCollector.o \
    $O/src/ndn/core/NDNProcessor.o \
    $O/src/ndn/tables/CS.o \
    $O/src/ndn/tables/FIB.o \
    $O/src/ndn/tables/PIT.o \
    $O/src/security/ids/IDS.o \
    $O/src/trident/ResilienceMonitor.o \
    $O/src/trident/TridentController.o \
    $O/src/trident/TrustRegistry.o \
    $O/src/vndn/node/RSUController.o \
    $O/src/vndn/v11/NodeTelemetry.o \
    $O/src/vndn/v11/V11NedFunctions.o \
    $O/src/vndn/node/VehicleController.o \
    $O/src/ndn/core/NdnControlMessages_m.o \
    $O/src/ndn/packets/NdnPackets_m.o

# Message files
MSGFILES = \
    src/ndn/core/NdnControlMessages.msg \
    src/ndn/packets/NdnPackets.msg

# SM files
SMFILES =

# Other makefile variables (-K)
INET4_5_PROJ=../inet4.5
VEINS_PROJ=../veins
VEINS_INET_PROJ=../veins_inet
SIMU5G_PROJ=../simu5g

#------------------------------------------------------------------------------

# Pull in OMNeT++ configuration (Makefile.inc)

ifneq ("$(OMNETPP_CONFIGFILE)","")
CONFIGFILE = $(OMNETPP_CONFIGFILE)
else
CONFIGFILE = $(shell opp_configfilepath)
endif

ifeq ("$(wildcard $(CONFIGFILE))","")
$(error Config file '$(CONFIGFILE)' does not exist -- add the OMNeT++ bin directory to the path so that opp_configfilepath can be found, or set the OMNETPP_CONFIGFILE variable to point to Makefile.inc)
endif

include $(CONFIGFILE)

# Simulation kernel and user interface libraries
OMNETPP_LIBS = $(OPPMAIN_LIB) $(USERIF_LIBS) $(KERNEL_LIBS) $(SYS_LIBS)
ifneq ($(PLATFORM),win32)
LIBS += -Wl,-rpath,$(abspath $(INET4_5_PROJ)/src) -Wl,-rpath,$(abspath $(VEINS_PROJ)/src) -Wl,-rpath,$(abspath $(VEINS_INET_PROJ)/src) -Wl,-rpath,$(abspath $(SIMU5G_PROJ)/src)
endif

COPTS = $(CFLAGS) $(IMPORT_DEFINES) -DINET_IMPORT -DVEINS_IMPORT -DVEINS_INET_IMPORT $(INCLUDE_PATH) -I$(OMNETPP_INCL_DIR)
MSGCOPTS = $(filter-out -D%,$(INCLUDE_PATH))
SMCOPTS =

# we want to recompile everything if COPTS changes,
# so we store COPTS into $COPTS_FILE (if COPTS has changed since last build)
# and make the object files depend on it
COPTS_FILE = $O/.last-copts
ifneq ("$(COPTS)","$(shell cat $(COPTS_FILE) 2>/dev/null || echo '')")
  $(shell $(MKPATH) "$O")
  $(file >$(COPTS_FILE),$(COPTS))
endif

#------------------------------------------------------------------------------
# User-supplied makefile fragment(s)
-include makefrag

#------------------------------------------------------------------------------

# Main target
all: $(TARGET_FILES)

$(TARGET_DIR)/% :: $O/%
	@mkdir -p $(TARGET_DIR)
	$(Q)$(LN) $< $@
ifeq ($(TOOLCHAIN_NAME),clang-msabi)
	-$(Q)-$(LN) $(<:%.dll=%.lib) $(@:%.dll=%.lib) 2>/dev/null

$O/$(TARGET_NAME).pdb: $O/$(TARGET)
endif

$O/$(TARGET): $(OBJS)  $(wildcard $(EXTRA_OBJS)) Makefile $(CONFIGFILE)
	@$(MKPATH) $O
	@echo Creating executable: $@
	$(Q)$(CXX) $(LDFLAGS) -o $O/$(TARGET) $(OBJS) $(EXTRA_OBJS) $(AS_NEEDED_OFF) $(WHOLE_ARCHIVE_ON) $(LIBS) $(WHOLE_ARCHIVE_OFF) $(OMNETPP_LIBS)

.PHONY: all clean cleanall depend msgheaders smheaders

# disabling all implicit rules
.SUFFIXES :
.PRECIOUS : %_m.h %_m.cc

$O/%.o: %.cc $(COPTS_FILE) | msgheaders smheaders
	@$(MKPATH) $(dir $@)
	$(qecho) "$<"
	$(Q)$(CXX) -c $(CXXFLAGS) $(COPTS) -o $@ $<

%_m.cc %_m.h: %.msg
	$(qecho) MSGC: $<
	$(Q)$(MSGC) -s _m.cc -MD -MP -MF $O/$(basename $<)_m.h.d $(MSGCOPTS) $?

%_sm.cc %_sm.h: %.sm
	$(qecho) SMC: $<
	$(Q)$(SMC) -c++ -suffix cc $(SMCOPTS) $?

msgheaders: $(MSGFILES:.msg=_m.h)

smheaders: $(SMFILES:.sm=_sm.h)

clean:
	$(qecho) Cleaning $(TARGET)
	$(Q)-rm -rf $O
	$(Q)-rm -f $(TARGET_FILES)
	$(Q)-rm -f $(call opp_rwildcard, . , *_m.cc *_m.h *_sm.cc *_sm.h)

cleanall:
	$(Q)$(CLEANALL_COMMAND)
	$(Q)-rm -rf $(PROJECT_OUTPUT_DIR)

help:
	@echo "$$HELP_SYNOPSYS"
	@echo "$$HELP_TARGETS"
	@echo "$$HELP_VARIABLES"
	@echo "$$HELP_EXAMPLES"

# include all dependencies
-include $(OBJS:%=%.d) $(MSGFILES:%.msg=$O/%_m.h.d)
