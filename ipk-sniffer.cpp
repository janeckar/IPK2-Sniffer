#include <iostream>
#include <cstring>
#include <string>
#include <getopt.h>
#include <stdbool.h>
#include <pcap.h>
#include <time.h>
#include <netinet/ether.h>
#include <netinet/icmp6.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/igmp.h>
using namespace std;

#define ONE_SECOND 1000
#define SIZE_ETHERNET 14
#define IP_HL(ip) (((ip)->ip_hl) & 0x0f)

class Convert
{
    public:
        static int strtoint(string str){
            int number;
            try{
                number = stoi(str);
            }
            catch (const invalid_argument & e) {
                cerr << "Stoi invalid argument!" << endl;
                exit(EXIT_FAILURE);
            }
            catch (const out_of_range & e) {
                cerr << "Stoi out of range!" << endl;
                exit(EXIT_FAILURE);
            }
            return number;
        }

        static int strtoint(string str, int from, int to){
            int number;
            try{
                number = stoi(str);
            }
            catch (const invalid_argument & e) {
                cerr << "Stoi invalid argument!" << endl;
                exit(EXIT_FAILURE);
            }
            catch (const out_of_range & e) {
                cerr << "Stoi out of range!" << endl;
                exit(EXIT_FAILURE);
            }
            if(number >=from && number <= to){
                return number;
            }
            else{
                cerr << "Number is out of range <" << from << ", " << to << ">!\n";
                exit(EXIT_FAILURE);
            }
        }
};

class Arg
{
    private:
        int argc;
        char** argv;
    public:
        const char* interface = "";
        int port = -1;
        int count = 1;
        bool tcp = false;
        bool udp = false;
        bool arp = false;
        bool icmp4 = false;
        bool icmp6 = false;
        bool ndp = false;
        bool igmp = false;
        bool mld = false;
        Arg(int argc, char* argv[]){
            this->argc = argc;
            this->argv = argv;
        }

        void parse()
        {
            int c;
            int digit_optind = 0;

            while (1) {
                int this_option_optind = optind ? optind : 1;
                int option_index = 0;
                static struct option long_options[] = {
                    {"interface", optional_argument, 0, 'i'},
                    {"tcp",       no_argument,       0, 't'},
                    {"udp",       no_argument,       0, 'u'},
                    {"arp",       no_argument,       0, 'a'},
                    {"icmp4",     no_argument,       0, 'f'},
                    {"icmp6",     no_argument,       0, 's'},
                    {"ndp",       no_argument,       0, 'd'},
                    {"igmp",      no_argument,       0, 'g'},
                    {"mld",       no_argument,       0, 'm'},
                    {0,           0,                 0,  0 }
                };

                c = getopt_long(argc, argv, "i::p:tun:",
                        long_options, &option_index);
                if (c == -1)
                    break;

                switch (c) {
                    case 'i':
// from: https://stackoverflow.com/questions/40594208/getopt-long-option-with-optional-argument
// author: ad absurdum
// answered Nov 14, 2016 at 18:53
// edited Jun 20, 2020 at 9:12
// used and modified by Radek Jančka Apr 17, 2023
                        if (optarg == NULL && argv[optind] != NULL
                            && argv[optind][0] != '-') { // not an option
                            this->interface = argv[optind];
                            ++optind;
                        } else if (optarg != NULL){  // handle case of argument immediately after option
                            this->interface = optarg;
                        }
                        break;
// end of citation
                    case 'p':
                        this->port = Convert::strtoint(optarg, 0, 65535);
                        break;

                    case 't':
                        this->tcp = true;
                        break;

                    case 'u':
                        this->udp = true;
                        break;

                    case 'a':
                        this->arp = true;
                        break;

                    case 'f':
                        this->icmp4 = true;
                        break;

                    case 's':
                        this->icmp6 = true;
                        break;

                    case 'd':
                        this->ndp = true;
                        break;

                    case 'g':
                        this->igmp = true;
                        break;

                    case 'm':
                        this->mld = true;
                        break;

                    case 'n':
                        this->count = Convert::strtoint(optarg);
                        break;

                    case '?':
                        break;

                    default:
                        printf("?? getopt returned character code 0%o ??\n", c);
                }
            }
        }

        void check_opt(){
            if(port > -1 && !(tcp || udp)){
                cerr << "Port number cannot be specified without tcp or udp protocol!" << endl;
                exit(EXIT_FAILURE);
            }
            else if(this->interface == "" && (port > -1||this->count > 1 || tcp || udp || arp || icmp4 ||
                                              icmp6 || ndp || igmp || mld)){
                cerr << "Interface was not specified but other options were specified!" << endl;
                exit(EXIT_FAILURE);
            }
        }
        

};

class Sniffer
{   private:
        static const char* create_filter_str(Arg args){
            string filter = "";
            if(args.tcp){
                filter.append("tcp ");
                if(args.port > -1){
                    filter.append("port %d ", args.port);
                }
            }
            if(args.udp){
                if(!filter.empty()){
                    filter.append("or ");
                }
                filter.append("udp ");
                if(args.port > -1){
                    filter.append("port %d ", args.port);
                }
            }
            if(args.icmp4){
                if(!filter.empty()){
                    filter.append("or ");
                }
                filter.append("ip proto 1 ");
            }
            if(args.icmp6){
                if(!filter.empty()){
                    filter.append("or ");
                }
                filter.append("ip6 proto 58 ");
            }
            if(args.igmp){
                if(!filter.empty()){
                    filter.append("or ");
                }
                filter.append("ip proto igmp ");
            }
            if(args.mld){
                if(!filter.empty()){
                    filter.append("or ");
                }
                filter.append("ip6 proto 130 or ip6 proto 131 or ip6 proto 132 ");
            }
            if(args.ndp){
                if(!filter.empty()){
                    filter.append("or ");
                }
                filter.append("ip6 proto 133 or ip6 proto 134 or ip6 proto 135 or ip6 proto 136 or ip6 proto 137 ");
            }
            if(!filter.empty()){
                filter.pop_back();
            }
            return filter.c_str();
        }
        
    public:
        static void list_intefaces(){
            char errbuf[PCAP_ERRBUF_SIZE];
            pcap_if_t* list;
            if(pcap_findalldevs(&list, errbuf) != PCAP_ERROR){
                pcap_if_t* tmp = list;
                cout << "Interfaces:\n";
                while(tmp){
                    cout << tmp->name << endl;
                    tmp = tmp->next;
                }
                pcap_freealldevs(list);
            }
            else{
                cerr << errbuf << endl;
                pcap_freealldevs(list);
                exit(EXIT_FAILURE);
            }
            
        }
        
        static void sniff(Arg args){
            //// modified from: https://www.tcpdump.org/pcap.html, viewed: Apr 17, 2023
            bpf_u_int32 mask;
	        bpf_u_int32 net;                // our ip adress
            pcap_t *handle;
            char errbuf[PCAP_ERRBUF_SIZE];
            struct bpf_program fp;          // compiled filter
            struct pcap_pkthdr header;
	        const u_char *packet;		    // actual packet

            if (pcap_lookupnet(args.interface, &net, &mask, errbuf) == PCAP_ERROR){
		        cerr << "Could not get netmask for interface " << args.interface << ": " << errbuf << endl;
		        net = 0;
                mask = 0;
	        }

            handle = pcap_open_live(args.interface, BUFSIZ, 1, ONE_SECOND, errbuf);
            if (handle == NULL) {
                cerr << "Could not open interface " << args.interface << ": " <<  errbuf << endl;
                exit(EXIT_FAILURE);
            }

            if (pcap_datalink(handle) != DLT_EN10MB){
                cerr << "Interface " << args.interface << " does not support ethernet headers" << endl;
                exit(EXIT_FAILURE);
            }

            const char* filter = create_filter_str(args);

            if (pcap_compile(handle, &fp, filter, 0, net) == PCAP_ERROR){
		        cerr << "Could not parse filter:: " << filter << " :: " << pcap_geterr(handle) << endl;
		        exit(EXIT_FAILURE);
	        }
            if (pcap_setfilter(handle, &fp) == PCAP_ERROR) {
		        cerr << "Could not set filter " << filter << ": " << pcap_geterr(handle) << endl;
		        exit(EXIT_FAILURE);
	        }
            //// end of citation 

            // Grab packets
            for(int i = 0; i < args.count; i++){
                packet = pcap_next(handle, &header);
                // Print time stamp
                char buf[80];
                struct tm ts;
                ts = *localtime(&header.ts.tv_sec);
                strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", &ts);
                printf("timestamp: %s.%06ld\n", buf, header.ts.tv_usec);

                // print MAC adresses
                const ethhdr *ethernet; /* The ethernet header */
                ethernet = (ethhdr*)(packet);
                // src MAC
                const unsigned char* source = ethernet->h_source;
                printf("src MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", source[0], source[1], source[2], source[3], source[4], source[5]);
                // dst MAC
                const unsigned char* dest = ethernet->h_dest;
                printf("dest MAC: %02x:%02x:%02x:%02x:%02x:%02x\n", dest[0], dest[1], dest[2], dest[3], dest[4], dest[5]);

                // Print frame length
                printf("frame length: %d bytes\n", header.caplen);

                // get IPv4 or IPv6
                ip *ip4 = (ip*)(packet + SIZE_ETHERNET);
                unsigned int ip_version = ip4->ip_v;
                if(ip_version == 4){
                    //// from: https://www.tcpdump.org/pcap.html, viewed: Apr 17, 2023
                    unsigned int ip_size = IP_HL(ip4)*4;
                    if (ip_size < 20) {
                        fprintf(stderr, "Invalid IP header length: %u bytes\n", ip_size);
                        exit(EXIT_FAILURE);
                    }
                    //// end of citation
                    char ip4_str[INET_ADDRSTRLEN];
                    // src ip
                    inet_ntop(AF_INET, &(ip4->ip_src), ip4_str, INET_ADDRSTRLEN);
                    printf("src IP: %s\n", ip4_str);
                    // dest ip
                    inet_ntop(AF_INET, &(ip4->ip_dst), ip4_str, INET_ADDRSTRLEN);
                    printf("dest IP: %s\n", ip4_str);
                }
                else if(ip_version == 6){
                    printf("pactet version 6\n");
                }

                // src port
                // dst port

                //print raw bytes

                cout << endl;
            }
            
            pcap_close(handle);
        } 

};

int main(int argc, char* argv[])
{
    Arg argpars = Arg(argc, argv);
    argpars.parse();
    argpars.check_opt();
    if(argpars.interface == ""){
        Sniffer::list_intefaces();
        exit(EXIT_SUCCESS);
    }
    cout << endl;
    Sniffer::sniff(argpars);

    exit(EXIT_SUCCESS);
}