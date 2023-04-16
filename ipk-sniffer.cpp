#include <iostream>
#include <getopt.h>
#include <stdbool.h>
#include <string>
using namespace std;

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
        string interface = "";
        int port = 0;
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
                    {"interface", required_argument, 0, 'i'},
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

                c = getopt_long(argc, argv, "i:p:tun:",
                        long_options, &option_index);
                if (c == -1)
                    break;

                switch (c) {
                    case 'i':
                        this->interface = optarg;
                        cout << "option i with value: " << optarg << endl;
                        break;

                    case 'p':
                        this->port = Convert::strtoint(optarg, 0, 65535);
                        cout << "option p with value: " << optarg << endl;
                        break;

                    case 't':
                        this->tcp = true;
                        cout << "option tcp protocol was specified" << endl;
                        break;

                    case 'u':
                        this->udp = true;
                        cout << "option udp protocol was specified" << endl;
                        break;

                    case 'a':
                        this->arp = true;
                        cout << "option arp was specified" << endl;
                        break;

                    case 'f':
                        this->icmp4 = true;
                        cout << "option icmp4 was specified" << endl;
                        break;

                    case 's':
                        this->icmp6 = true;
                        cout << "option icmp6 was specified" << endl;
                        break;

                    case 'd':
                        this->ndp = true;
                        cout << "option ndp was specified" << endl;
                        break;

                    case 'g':
                        this->igmp = true;
                        cout << "option igmp was specified" << endl;
                        break;

                    case 'm':
                        this->mld = true;
                        cout << "option mld was specified" << endl;
                        break;

                    case 'n':
                        this->count = Convert::strtoint(optarg);
                        cout << "option n with value: " << optarg << endl;
                        break;

                    case '?':
                        break;

                    default:
                        printf("?? getopt returned character code 0%o ??\n", c);
                }
            }
        }

};

int main(int argc, char* argv[])
{
    Arg argpars = Arg(argc, argv);
    argpars.parse();

    exit(EXIT_SUCCESS);
}