package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
	"strings"

	"BEAGLE/tools/dashboard"
	"BEAGLE/tools/sniffer"
	"BEAGLE/tools/startup"
	"BEAGLE/tools/watchdog"
)

// Version info (update as you go)
const version = "v0.1.08"

var Sys *startup.SystemInfo // Global variable to hold system info
var err error               // Error variable for use in main

func main() {
	// CLI flag to disable banner
	bare := flag.Bool("bare", false, "Run without ASCII banner")
	flag.Parse()

	if !*bare {
		printBanner()
	}
	Sys, err = startup.DetectSystem()
	if err != nil {
		fmt.Println("🐾 Error:", err)
		return
	}

	displayOS := Sys.OS
	if Sys.OS == "darwin" {
		displayOS = "MacOS"
	} //show MacOS instead of darwin. personal pref, get over it

	fmt.Printf("🐶 BEAGLE started on %s | interface: %s | terminal: %s\n",
		displayOS, Sys.Interface, Sys.Terminal)

	// Main menu
	fmt.Println("\nWhat would you like BEAGLE to do?")
	fmt.Println("1) Packet Sniffer")
	fmt.Println("2) Network Summary (overview)")
	fmt.Println("3) WatchDog (flag suspicious ports)")
	fmt.Println("4) Traceroute (basic)")
	fmt.Println("5) Exit")

	reader := bufio.NewReader(os.Stdin)
	fmt.Print("Enter choice: ")
	choice, _ := reader.ReadString('\n')
	choice = strings.TrimSpace(choice)

	switch choice {
	case "1":
		fmt.Println("🐾 I'll sniff 'em out… woof 🐶")
		runPacketSniffer()

	/*	err := launcher.LaunchInNewTerminal(sys, "cd Documents/goProjects/ProjectFiles/BEAGLE go run main.go --sniffer")
		if err != nil {
			fmt.Println("🐾 Launch error:", err)
		}
		//this^ is broken for now so will not be implemented until later
	*/

	case "2":
		fmt.Println("📊 I'll keep my eye out… woof 🐶")
		runDashboard()

	/*	err := launcher.LaunchInNewTerminal(sys, "go run main.go --dashboard")
		if err != nil {
			fmt.Println("🐾 Launch error:", err)
		}
		//this^ is broken for now so will not be implemented until later
	*/

	case "3":
		fmt.Println("🚨 I'm on alert… woof 🐶")
		runWatchDog()

	/*	err := launcher.LaunchInNewTerminal(sys, "go run main.go --watchdog")
		if err != nil {
			fmt.Println("🐾 Launch error:", err)
		}
		//this^ is broken for now so will not be implemented until later
	*/

	case "4":
		fmt.Println("🌐 I'll Track 'em… woof 🐶")
		runTraceroute()

	/*	err := launcher.LaunchInNewTerminal(sys, "go run main.go --traceroute")
		if err != nil {
			fmt.Println("🐾 Launch error:", err)
		}
		//this^ is broken for now so will not be implemented until later
	*/

	case "5":
		fmt.Println("Exiting… woof 🐶")
		os.Exit(0)
	default:
		fmt.Println("Do you want me to help? Try again.")
	}
}

func printBanner() {
	fmt.Println(`
                                                                                         
                           -##############-
                     -###--     .-----------##+
                  -##----    --------------#---##+
                 ####--    ---###+--------##-----+##
                ##.+#+   ---##@@####-----##-------+###
            .#####-     .--#--####+##---##---------+--#+
        #######+         ----#####-----#----------#----+#-
        ########          -----------##------------------##.
       ##..    ----..        -------#----------------------##
        #-#      # -.          ---##-----------------------##.         BEAGLE v0.1.0
         ###..    .              -#-----------------------#+         --------------------
        -#---##+ .              +##---------------------##               Basic
         +###-   .+#########+....##------------------+##                 Evaluation &
                          ##      #+---------------##.                   Analysis of
                           #+      ##+--------+####+                     Gateway &
                           ##          +###+.########                    Link
                          -#               +##########                   Events
                         ##               #############-
                        ##               -##BEAGLE#IS####              Author: Layne Johnson
                       #+                ###A#GOOD#GIRL###+            License: MIT
                      ##                .##KEEPING#WATCH####           Release: 09-2025
                      #.                .#####OVER#YOUR#######         L
                      #..               .#######NETWORK########-
                      ##.          .     ##########NAMED#########
                      ##+..       .-       +#####FOR#MY#DOG#######+              #.
                     #+ ##...     -+           +####SPIRIT##########             ##
                    #+    ##......+#          ..#####################.          .##+
                   #-      .##....##         ..+#####      ###########          ####
                 .#.      ....+## ##        ..-####.      +###########.        #####
                -#.      ...-#-  -#+       ..-#####       ############+      ######
               ##       ..-##.   .#.      ..-######       ############+ .+####+###
         -#####-       .-#- .#..-##      ..+#.-#####       -### #################
       #+  #         .-###-+#- .        ..## #####.           +##############
      ## +#        ..###  +# #.        ..##   ## ..#...........-###
       .....--------..----+###########################+---

	   (To hide this banner, run with the -bare flag.)
	`)
	fmt.Printf("BEAGLE %s — Basic Evaluation & Analysis of Gateway & Link Events\n", version)
}

// Stub functions for now
func runPacketSniffer() {
	fmt.Print("  press Ctrl+C to stop.")
	startup.EnsurePrivileges("sniffer")
	device := Sys.Interface
	// Could prompt user or detect dynamically in future
	if err := sniffer.StartPacketSniffer(device); err != nil {
		fmt.Fprintf(os.Stderr, "Packet sniffer error: %v\n", err)
	}
	// Potentially could add more functionality here
	// Print packet summary, stats, etc.
	// Update: these features were added to tool: Dashboard
}

func runDashboard() {
	fmt.Print("  please wait. press Ctrl+C to stop.")
	startup.EnsurePrivileges("dashboard")

	device := Sys.Interface
	dashboard.DashboardInteractive(device)
}

var watchdogStop chan bool

func runWatchDog() {
	fmt.Println("🚨 Starting watchdog in background…")
	startup.EnsurePrivileges("watchdog")
	device := Sys.Interface

	stop, err := watchdog.RunWatchdog(device)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Watchdog error: %v\n", err)
		return
	}
	watchdogStop = stop
	fmt.Println("Watchdog is active! You can keep using BEAGLE.")
}

func runTraceroute() {
	fmt.Println("   press Ctrl+C to stop")
	// TODO: -implement later-
	// also tracerroute is harder to do than I thought
	fmt.Println("   (traceroute is not yet implemented, but will be in future releases)")
	// This is a placeholder for future traceroute functionality
}
