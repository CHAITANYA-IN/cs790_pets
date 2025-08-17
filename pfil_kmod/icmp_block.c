#include <sys/types.h>
#include <sys/cdefs.h>
#include <sys/socket.h>
#include <sys/param.h>
#include <sys/syslimits.h>

// Kernel module header files
#include <sys/module.h>
#include <sys/kernel.h>
#include <sys/systm.h>

// PFil header files
#include <sys/mbuf.h>
#include <net/pfil.h>

#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>

#include <net/if.h>
#include <net/if_var.h>
#include <net/if_types.h>

char *interface1 = "em1";
char *interface2 = "em2";

static unsigned long long dropped_packets = 0;
static pfil_hook_t phook = NULL;


static pfil_return_t
icmp_block_func(pfil_packet_t pkt, struct ifnet *ifp, int direction, void *ruleset, struct inpcb *inp) {
    if (
        direction == PFIL_IN && // Only process incoming packets
        ifp &&
        ifp->if_type == IFT_ETHER && // Only process Ethernet interfaces
        !(ifp->if_flags & IFF_LOOPBACK) && // Ignore loopback traffic
        (!strncmp(interface1, ifp->if_xname, 4) || !strncmp(interface2, ifp->if_xname, 4)) && // Coming from em1 or em2 interfaces
        (pkt.m && *pkt.m) // Ensure packet is not NULL
    ) {
        struct mbuf *m = *pkt.m;

        // Ensure enough buffer for IP header
        if (m->m_len < sizeof(struct ip)) {
            if ((m = m_pullup(m, sizeof(struct ip))) == NULL) {
                printf("ICMP_BLOCK: Failed to pullup IP header\n");
                return PFIL_PASS;
            }
        }

        // Check if ICMP packet
        struct ip *ip_hdr = mtod(m, struct ip *);
        if (ip_hdr->ip_p != IPPROTO_ICMP) {
            return PFIL_PASS;
        }
        int ip_header_len = ip_hdr->ip_hl << 2;

        // Ensure enough buffer for ICMP header
        if ((m = m_pullup(m, ip_header_len + sizeof(struct icmp))) == NULL) {
            printf("ICMP_BLOCK: Failed to pullup ICMP header\n");
            return PFIL_PASS;
        }

        // Check if packet is ICMP Echo Request
        struct icmp *icmp_hdr = (struct icmp *)((char *)ip_hdr + ip_header_len);
        if (icmp_hdr->icmp_type == ICMP_ECHO) {
            dropped_packets++;
            printf("ICMP_BLOCK: [Interface %s] #%llu Packet Dropped (Size: %d bytes)\n",
                ifp->if_xname,
                dropped_packets,
                m->m_pkthdr.len
            );
            return PFIL_DROPPED;
        }
    }
    return PFIL_PASS;
}


static int
icmp_block_event_handler(module_t mod, int event_type, void *arg) {
    int error = 0;

    switch (event_type) {
        case MOD_LOAD:
            printf("ICMP_BLOCK: Module loading...\n");

            struct pfil_hook_args pho_args = {
                .pa_version = PFIL_VERSION,
                .pa_flags = PFIL_IN,
                .pa_type = PFIL_TYPE_IP4,
                .pa_func = icmp_block_func,
                .pa_ruleset = NULL,
                .pa_modname = "icmp_block",
                .pa_rulname = "icmp_block_rule",
            };

            if(!(phook = pfil_add_hook(&pho_args))) {
                printf("ICMP_BLOCK: Failed to register pfil hook\n");
                return ENOMEM;
            }
            printf("ICMP_BLOCK: Hook added successfully\n");

            struct pfil_link_args pl_args = {
                .pa_version = PFIL_VERSION,
                .pa_flags = PFIL_IN,
                .pa_headname = "inet",
                .pa_modname = "icmp_block",
                .pa_rulname = "icmp_block_rule"
            };

            error = pfil_link(&pl_args);
            if (error) {
                printf("ICMP_BLOCK: Failed to link to inet head: %d\n", error);
                pfil_remove_hook(phook);
                return error;
            }
            printf("ICMP_BLOCK: Module linked to inet head\n");
            break;

        case MOD_UNLOAD:
            printf("ICMP_BLOCK: Module unloading...\n");
            if (phook) {
                pfil_remove_hook(phook);
                printf("ICMP_BLOCK: Hook removed | Dropped Packets: %lld\n", dropped_packets);
            }
            printf("ICMP_BLOCK: Module unloaded\n");
            break;

        default:
            return EOPNOTSUPP;
    }
    return 0;
}

static moduledata_t icmp_block_mod = {
    "icmp_block",
    icmp_block_event_handler,
    NULL
};

DECLARE_MODULE(icmp_block, icmp_block_mod, SI_SUB_PROTO_IFATTACHDOMAIN, SI_ORDER_ANY);
