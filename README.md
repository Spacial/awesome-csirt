# CSIRT [![Awesome](https://awesome.re/badge.svg)](https://github.com/sindresorhus/awesome)

**Please contribute through pull requests ;)** See [CONTRIBUTING](CONTRIBUTING.md). Repo tasks are tracked in [PROGRESS](PROGRESS.md).

Another great list: [awesome-incident-response](https://github.com/meirwah/awesome-incident-response)

## Contents

- [Repository Files](#repository-files)
- [Getting Started](#getting-started)
  - [Books](#books)
  - [Resources](#resources)
  - [Articles](#articles)
  - [Sources](#sources)
  - [Other Repos](#other-repos)
- [Contributing](#contributing)

## Repository Files

Local resources kept in this repository:

### Topic Lists

- [BlockChain](lists/blockchain.md)
- [Books](lists/books.md)
- [Botnets](lists/botnets.md)
- [Buffer 0verfl0w Links](lists/buffer-overflow.md)
- [Great resource collection by Cert.br](lists/cert-br.md)
- [CVEs and PoCs Resources](lists/cves-pocs.md)
- [Defense & Secure Development](lists/defense-secure-development.md)
- [Detection & Monitoring](lists/detection-monitoring.md)
- [Digital Forensics](lists/digital-forensics.md)
- [Hardware, ICS & Radio](lists/hardware-ics-radio.md)
- [Incident Response & Coordination](lists/incident-response.md)
- [Malware Analysis & Reverse Engineering](lists/malware-analysis.md)
- [Miscellaneous](lists/miscellaneous.md)
- [MISP](lists/misp.md)
- [News](lists/news.md)
- [Offensive Security](lists/offensive-security.md)
- [PDF Analysis links](lists/pdf-analysis.md)
- [Platforms](lists/platforms.md)
- [Practice (CTFs)](lists/practice.md)
- [Python Related Links](lists/python.md)
- [Security General](lists/security-projects.md)
- [SQL Injections Collection](lists/sql-injection.md)
- [Threat Intelligence](lists/threat-intelligence.md)
- [Tools](lists/tools.md)
- [Vulnerabilities & Exploitation](lists/vulnerabilities-exploitation.md)
- [Good Tweets](lists/windows-tweets.md)

### Code and Samples

- [PoCs](pocs/): proof-of-concept exploits (handle with care).
- [Scripts](scripts/): small helper scripts.
- [Intel](intel/): threat intel artifacts (e.g. Emotet C2 list, 2019).
- [Images](assets/img/)

## Getting Started

### Books

- Nice list [here](lists/books.md) by [Cert.BR](http://www.cert.br)
- [Practical Cryptography for Developers](https://cryptobook.nakov.com/), [github](https://github.com/nakov/practical-cryptography-for-developers-book)
- [The Book of Secret Knowledge](https://github.com/trimstray/the-book-of-secret-knowledge)
- [Security Engineering](https://www.cl.cam.ac.uk/~rja14/book.html) — Third Edition
- [The Cyber Plumber's Handbook](https://cph.opsdisk.com/index.html#students)

### Resources

- [13 Best New Software Security Books To Read In 2021](https://bookauthority.org/books/new-software-security-books)
- [pwn.college](https://pwn.college/) is a first-stage education platform for students (and other interested parties) to learn about, and practice, core cybersecurity concepts in a hands-on fashion. It is designed to take a “white belt” in cybersecurity to becoming a “blue belt”, able to approach (simple) CTFs and wargames. The philosophy of pwn.college is “practice makes perfect”.
  - [Assembly Crash Course](https://dvvyn.medium.com/pwn-college-assembly-crash-course-cb0eb4aba719)
- ['pwnable.kr'](https://pwnable.kr/) is a non-commercial wargame site which provides various pwn challenges regarding system exploitation. the main purpose of pwnable.kr is 'fun'.
- [Pwnable.tw](https://pwnable.tw/) is a wargame site for hackers to test and expand their binary exploiting skills.
- [Security Zines](https://securityzines.com/#comics): graphical way of learning concepts of Application & Web Security.

#### Training and Certifications

- [OSWE](https://github.com/timip/OSWE): OSWE Preparation.
- [AWAE-PREP](https://github.com/wetw0rk/AWAE-PREP): This repository will serve as the "master" repo containing all trainings and tutorials done in preparation for OSWE in conjunction with the AWAE course. This repo will likely contain custom code by me and various courses.
- [offsec_WE](https://github.com/sailay1996/offsec_WE): learning case to prepare OSWE
- [AWAE-Preparation](https://github.com/M507/AWAE-Preparation): This repository will contain all trainings and tutorials I have done/read to prepare for OSWE / AWAE.
- [From AWAE to OSWE: The Preparation Guide](https://hansesecure.de/2019/08/from-awae-to-oswe-the-preperation-guide/?lang=en)
- [Awesome Infosec](https://github.com/onlurking/awesome-infosec): A curated list of awesome infosec courses and training resources.
- [Security Certification Progress Chart](https://twitter.com/Marmusha/status/1222810038898712576/photo/1)
- [study material used for the 2018 CISSP exam](https://github.com/so87/CISSP-Study-Guide), [site](https://simonowens157.gitlab.io/cissp/)
- [JustTryHarder](https://github.com/sinfulz/JustTryHarder): a cheat sheet which will aid you through the PWK course & the OSCP Exam. (Inspired by PayloadAllTheThings).
- [Hacking Your Pen Testing / Red Teaming Career: Part 1](https://medium.com/munrobotic/hacking-your-pen-testing-red-teaming-career-part-1-cc816aca0980)
- [PentesterAcademy](https://www.pentesteracademy.com/): Courses and Online Labs.
- [OSCE-exam-practice](https://github.com/epi052/OSCE-exam-practice), [OSCE Exam Practice - Part IX (LTER via SEH Overwrite w/ Restricted Character Set)](https://epi052.gitlab.io/notes-to-self/blog/2020-05-25-osce-exam-practice-part-nine/)
- [RED TEAM Operator: Malware Development Essentials Course](https://institute.sektor7.net/red-team-operator-malware-development-essentials) and [RED TEAM Operator: Malware Development Intermediate Course](https://institute.sektor7.net/rto-maldev-intermediate)
- [OSCP Journey](https://diesec.home.blog/2020/10/11/oscp-journey/)
- [Learning from your mistakes as an offensive security professional](https://ualvesdias.medium.com/learning-from-your-mistakes-as-an-offensive-security-professional-e1001452977d)
- [Burp Suite Academy](https://www.deepfryd.com/burp-academy-apprentice/)
- [The Ultimate List of SANS Cheat Sheets](https://www.sans.org/blog/the-ultimate-list-of-sans-cheat-sheets/)
- [Posters: Pen Testing](https://www.sans.org/security-resources/posters/pen-testing)
- [#OSCP exam advice thread.](https://twitter.com/rana__khalil/status/1283578422904664065)
- [Targeted Malware Reverse Engineering Workshop](https://www.brighttalk.com/webcast/15591/477861)
- [opsec](https://github.com/CATx003/opsec): Counter Surveillance and OPSEC research.
- [Guide-CEH-Practical-Master](https://github.com/CyberSecurityUP/Guide-CEH-Practical-Master)
- [Understand Kerberos Delegation, Active Directory Security Descriptors, Windows Lateral Movements, etcc.](https://attl4s.github.io/)
- [CyberDefenders](https://cyberdefenders.org/) is a training platform focused on the defensive side of cybersecurity, aiming to provide a place for blue teams to practice, validate the skills they have, and acquire the ones they need.
- (pt-br) [OSCP — Meu caminho até a terra prometida.](https://lfgrillo83.medium.com/oscp-meu-caminho-at%C3%A9-a-terra-prometida-844f029f3e22)
- [psylinux](https://github.com/psylinux/Presentations)
- [How I Passed OSCP with 100 points in 12 hours without Metasploit in my first attempt](https://infosecwriteups.com/how-i-passed-oscp-with-100-points-in-12-hours-without-metasploit-in-my-first-attempt-dc8d03366f33)
- [SOC Core Skills w/ John Strand](https://www.antisyphontraining.com/soc-core-skills-w-john-strand/)
- [awesome-cyber-skills](https://github.com/joe-shenouda/awesome-cyber-skills): A curated list of hacking environments where you can train your cyber skills legally and safely.

#### Conferences and Slides

- [H2HC 2017](https://github.com/h2hconference/2017): H2HC 2017 Slides/Materials/Presentations
  - [H2HC 2018](https://github.com/h2hconference/2018): Slides/Materials/Presentations
  - [JavaDeserH2HC](https://github.com/joaomatosf/JavaDeserH2HC): Sample codes written for the Hackers to Hackers Conference magazine 2017 (H2HC).
- CCC:
  - [Modchips of the State](https://media.ccc.de/v/35c3-9597-modchips_of_the_state#t=22): Hardware implants in the supply-chain - CCC 2018
- BlackHat:
  - 2014 Keynote: [Cybersecurity as Realpolitik](https://duo.com/blog/black-hat-2014-keynote-cybersecurity-as-realpolitik), amazing keynote by Dan Geer (Geertinho)
  - [Kudelski Security's 2018 pre-Black Hat crypto challenge](https://github.com/kudelskisecurity/cryptochallenge18)
  - 2018: [Expert demonstrated a new PHP code execution attack](https://securityaffairs.co/wordpress/75419/hacking/php-code-execution-attack.html)
  - 2021:
    - [MFA-ing the Un-MFA-ble: Protecting Auth Systems' Core Secrets](https://i.blackhat.com/USA21/Wednesday-Handouts/us-21-MFA-Ing-The-Un-MFA-Ble-Protecting-Auth-Systems-Core-Secrets.pdf). [tal be'ery](https://twitter.com/TalBeerySec/status/1422986325234491396/photo/1)
- DEFCON:
  - 2018: [Doublethink](https://www.robertxiao.ca/hacking/defcon2018-assembly-polyglot/): 8-Architecture Assembly Polyglot by Robert Xiao
  - 2021:
    - [OpenSOC Blue Team CTF @ DEFCON 29 FAQ](https://docs.google.com/document/d/13VuTyytIOtuazPHWRCOBGVB5ZBcgAvLvicrQv0WMdPo/edit)
    - [Using Barq to perform AWS Post-Exploitation Actions](https://twitter.com/cloudvillage_dc/status/1424086510245093376) [Terraform hacking talk](https://twitter.com/mazen160/status/1423344846526369793/photo/1)
- [SBSeg 2018](http://portaldeconteudo.sbc.org.br/index.php/sbseg): Simpósio Brasileiro em Segurança da Informação e de Sistemas Computacionais (SBSeg)
- Objective by the Sea (2018):
- BlackHoodie 2018 Workshop: [An Introduction To Binary Exploitation](https://github.com/tharina/BlackHoodie-2018-Workshop)
- [r2con2020](https://rada.re/con/) [stuff](https://github.com/radareorg/r2con2020)
  - [workshop: semi-automatic code deobfuscation](https://github.com/mrphrazer/r2con2020_deobfuscation)
  - [r2con2020 DAY3 Live Stream](https://www.youtube.com/watch?v=A9wodVpSFds)
- [hack.lu](https://hack.lu)
- [Hack.lu 2019 Day #1 Wrap-Up](https://blog.rootshell.be/2019/10/22/hack-lu-2019-day-1-wrap-up/)
- [Hack.lu 2021 Stonks Socket](https://mem2019.github.io/jekyll/update/2021/10/31/HackLu2021-Stonks-Socket.html)
- [How to R&D hacking toys for fun & no-profit](https://troopers.de/downloads/troopers19/TROOPERS19_NGI_RT_Hacking_Toys_For_Fun.pdf)
- [From Assembly to JavaScript and back](https://github.com/rh0dev/slides/blob/master/OffensiveCon2018_From_Assembly_to_JavaScript_and_back.pdf) (OffensiveCon2018)
- [ARM-based IoT Exploit Development](https://hardwaresecurity.training/trainings/arm-west-2018/)
- (pt-br) [Uma Introdução a Threat Intelligence e Threat Hunting para Empresas Sem Orçamento Infinito](https://www.slideshare.net/AlexandreSieira/uma-introduo-a-threat-intelligence-e-threat-hunting-para-empresas-sem-oramento-infinito)
- Outflank [Presentations](https://github.com/outflanknl/Presentations)
- [The Art of De-obfuscation](https://speakerdeck.com/ntddk/the-art-of-de-obfuscation)
- [Smartphone Privacy](https://conference.hitb.org/hitbsecconf2018pek/materials/D2T2%20-%20How%20Your%20Smartphone%20Tracks%20Your%20Entire%20Life%20-%20Vladimir%20Katalov.pdf): How Your Smartphone Tracks Your Entire Life
- [Fun with LDAP and Kerberos- in AD environments](https://speakerd.s3.amazonaws.com/presentations/1ddba788017347ff8cfdb3336204fd17/FunWithLDAPandKerberos_Flathers_Thotcon2018_05052018.pdf)
- [Analysis and recommendations for standardization in penetration testing and vulnerability assessment](http://eprints.lancs.ac.uk/74275/1/Penetration_testing_online_2.pdf)
- [The Second Crypto War—What's Different Now](https://www.usenix.org/conference/usenixsecurity18/presentation/landau) (by Susan Landau, Bridge Professor of Cyber Security and Policy, Tufts University)
- [The 35C3 halfnarp](https://halfnarp.events.ccc.de/)
- [SeL4-Enabled Security Mechanisms for Cyber-Physical Systems](https://www.sel4-us.org/summit/presentations/Session_4_Talk_2_Payton_Nogin_HRL.pdf)
- [Mojave's Sandbox is Leaky](https://www.youtube.com/watch?v=sW2zlW7lMjM)
- [Code Obfuscation 10**2+(2*a+3)%2](https://www.synacktiv.com/ressources/jsecin_code_obfu.pdf)
- [DeepState](http://www.petergoodman.me/docs/secdev-2018-slides.pdf): Bringing vulnerability detection tools into the development lifecycle, [paper](http://www.petergoodman.me/docs/bar-2018-paper.pdf): DeepState: Symbolic Unit Testing for C and C++
- [Hardware Memory Tagging to make C/C++ memory safe(r)](https://github.com/google/sanitizers/blob/master/hwaddress-sanitizer/Hardware%20Memory%20Tagging%20to%20make%20C_C%2B%2B%20memory%20safe%28r%29%20-%20iSecCon%202018.pdf)
- [wallet.fail](https://media.ccc.de/v/35c3-9563-wallet_fail#t=1152): Hacking the most popular cryptocurrency hardware wallets
- [Reverse Engineering](https://docs.google.com/presentation/d/1ljVUiXVi2PfEdolGXr7Wpepj0x2RxaOo9rzMKWXebG4/mobilepresent?slide=id.p): Closed, heterogeneous platforms and the defenders’ dilemma Looking back at the last 20 years of RE and looking ahead at the next few SSTIC 2018 -- Thomas Dullien (“Halvar Flake”)
- [Workshop-BSidesMunich2018](https://github.com/invictus1306/Workshop-BSidesMunich2018): ARM shellcode and exploit development - BSidesMunich 2018
- [REhint's Publications](https://github.com/REhints/Publications).
- [INFILTRATE 2019 Demo Materials](https://github.com/0xAlexei/INFILTRATE2019)
- [A Practical Approach to Purple Teaming](http://www.irongeek.com/i.php?page=videos/showmecon2019/showmecon-2019-00-a-practical-approach-to-purple-teaming-matt-thelen)
- [The Beginner Malware Analysis Course + VirusBay Access](https://0verfl0w.podia.com/beginner-analysis-course-vb-access)
- [ConPresentations](https://github.com/maddiestone/ConPresentations) by Maddie Stone.
- [Venturing into the Dark](https://gist.github.com/lystena/eb0bb2489c70974b685ac01de770c429)- a review of Dark Side Ops 2: Adversary Simulation
- [0x0g-2018-badge](https://github.com/google/0x0g-2018-badge).
- [Virtual Cybersecurity Conferences](https://github.com/santosomar/virtualseccons): An ongoing list of virtual cybersecurity conferences.
- [The speaker and schedule data for GrayHat to populate Hacker Tracker and the main GrayHat website.](https://github.com/Grayhat-Co/hacker-tracker-data)
- [WebSploit Labs workshop hosted by the Red Team Village during YASCON](https://github.com/santosomar/YASCON)
- [Japan Security Analyst Conference Virtual Edition](https://jsac.jpcert.or.jp/index.html)
- [{baby,mama,gran}-a-fallen-lap-ray DEFCON 2021 Quals](https://github.com/o-o-overflow/dc2021q-a-fallen-lap-ray)
- [Developing Secure Systems Summit (DS3)](https://ds3summit.github.io/): The state of the art in developing secure computer systems is advancing rapidly, with progress in several communities around the world spanning the software industry, academia, research labs, and governments.
- [PoC demo for HITB Amsterdam 2021](https://github.com/ssteo/hitbsecconf2021ams-poc): Playing hide-n-seek with AWS GuardDuty: Post-DNS era covert channel for C&C and data exfiltration.
- [Securing Cyber-Physical Systems: moving beyond fear](https://www.sstic.org/media/SSTIC2021/SSTIC-actes/ouverture_2021/SSTIC2021-Slides-ouverture_2021-zanero.pdf)
- [Speaking materials from conferences](https://github.com/tim-scythe/conference-materials) by Tim Scythe
- [TheGlasshouseCtr](https://www.twitch.tv/videos/1088483736)
- [Open Source Security Day on Google Open Source Live](https://opensourcelive.withgoogle.com/events/security)
- [hardik05](https://github.com/hardik05/Conferences): My conference presentations and Materials for them.
- [30th USENIX Security Symposium](https://2459d6dc103cb5933875-c0245c5c937c5dedcca3f1764ecc9b2f.ssl.cf2.rackcdn.com/sec21/sec21_full_proceedings.pdf)
- [The Hijackers Guide to the Galaxy:Off-path Taking over Internet Resources](https://storage.googleapis.com/site-media-prod/meetings/NANOG83/2401/20211102_Dai_The_Hijackers_Guide_v1.pdf)

#### Sans

- Quiz:
- [Quick Analysis of a Modular InfoStealer](https://isc.sans.edu/forums/diary/Quick+Analysis+of+a+Modular+InfoStealer/27264/)
- [Example of Cleartext Cobalt Strike Traffic](https://isc.sans.edu/diary/27300)
- [SEC642 papers](https://github.com/SEC642/SEC642_papers): This repository is a collection of papers used in the course that has been deprecated on the wide internet.
- ["Serverless" Phishing Campaign](https://isc.sans.edu/forums/diary/Serverless+Phishing+Campaign/27446/)
- [SANS CTI Summit 2021](https://github.com/sfakiana/SANS-CTI-Summit-2021)
- [SANS Virtual Summits Will Be FREE for the Community in 2021](https://www.sans.org/blog/sans-virtual-summits-free-2021/)

### Articles

- [The Accidental Altruist: Inferring Altruism from an Extraterrestrial Signal](https://link.springer.com/chapter/10.1007/978-3-642-37750-1_9)
- [Interstellar communication. IX. Message decontamination is impossible](https://arxiv.org/abs/1802.02180) [Schneier post](https://www.schneier.com/blog/archives/2018/03/malware_from_sp.html)
- [[1808.00659] Chaff Bugs: Deterring Attackers by Making Software Buggier](https://arxiv.org/abs/1808.00659)
- [[1809.08325] The Rise of Certificate Transparency and Its Implications on the Internet Ecosystem](https://arxiv.org/abs/1809.08325)
- [DeepMasterPrints: Generating MasterPrints for Dictionary Attacks via Latent Variable Evolution](https://arxiv.org/abs/1705.07386)
- [The Hunt for 3ve](https://services.google.com/fh/files/blogs/3ve_google_whiteops_whitepaper_final_nov_2018.pdf): Taking down a major ad fraud operation through industry collaboration.
- [Page Cache Attacks](https://arxiv.org/abs/1901.01161): We present a new hardware-agnostic side-channel attack that targets one of the most fundamental software caches in modern computer systems: the operating system page cache.
- [Identification and Illustration of Insecure Direct Object References and their Countermeasures](https://www.researchgate.net/publication/307580906_Identification_and_Illustration_of_Insecure_Direct_Object_References_and_their_Countermeasures)
- [China’s Maxim](https://scholarcommons.usf.edu/cgi/viewcontent.cgi?article=1050&context=mca): Leave No Access Point Unexploited: The Hidden Story of China Telecom’s BGP Hijacking
- [Mailto: Me Your Secrets. On Bugs and Features in Email End-to-End Encryption](https://www.nds.ruhr-uni-bochum.de/media/nds/veroeffentlichungen/2020/08/15/mailto-paper.pdf)
- [Everything Old is New Again: Binary Security of WebAssembly](https://www.usenix.org/conference/usenixsecurity20/presentation/lehmann)
- [Discovering Suspicious APT Behaviors by Analyzing DNS Activities](https://www.ncbi.nlm.nih.gov/pmc/articles/PMC7038486/)
- [Harvard Belfer National Cyber Power Index 2020](https://dataverse.harvard.edu/dataset.xhtml?persistentId=doi:10.7910/DVN/LT55JY)
- [Quantum Blockchain using entanglement in time](https://arxiv.org/pdf/1804.05979.pdf)
- [Reflections on Trusting Trust](https://www.win.tue.nl/~aeb/linux/hh/thompson/trust.html)
- [I See Dead µops: Leaking Secrets via Intel/AMD Micro-Op Caches](http://www.cs.virginia.edu/venkat/papers/isca2021a.pdf)
- [BIAS: Bluetooth Impersonation AttackS](https://francozappa.github.io/about-bias/publication/antonioli-20-bias/antonioli-20-bias.pdf)
- [LOKI: Hardening Code Obfuscation Against Automated Attacks](https://arxiv.org/pdf/2106.08913.pdf)
- [FPGA-Based Near-Memory Acceleration of Modern Data-Intensive Applications](https://www.computer.org/csdl/magazine/mi/5555/01/09451578/1ujXMrdyEuY) [arxiv](https://arxiv.org/abs/2106.06433)

---

### Sources

Some good places to visit:

- [hasherezade's 1001 nights](https://hshrzd.wordpress.com)
  - [How to start RE/malware analysis? | hasherezade's 1001 nights](https://hshrzd.wordpress.com/how-to-start/)
- [List of Helpful Information Security Multimedia](https://github.com/1337list/ephemera-miscellany/blob/master/hackertalkytalk.md)
- [pocorgtfo](https://github.com/angea/pocorgtfo): a "PoC or GTFO" mirror with extra article index, direct links and clean PDFs.
- [FIDO ECDAA Algorithm](https://fidoalliance.org/specs/fido-v2.0-id-20180227/fido-ecdaa-algorithm-v2.0-id-20180227.html#ecdaa-sign)
- [stamparm](https://github.com/stamparm): Miroslav Stampar Repositories (a lot of good stuff)
- Github repos:
  - [gabrielmachado](https://github.com/gabrielmachado/)
- Damn Vulnerable Web Application:
  - [Damn Vulnerable Web Application Docker container](https://hub.docker.com/r/vulnerables/web-dvwa/)
  - [Damn Vulnerable Web Application (DVWA)](https://github.com/ethicalhack3r/DVWA)
  - [Damn Vulnerable C Program](https://github.com/hardik05/Damn_Vulnerable_C_Program): a c program containing vulnerable code for common types of vulnerabilities, can be used to show fuzzing concepts.
- [vvmlist](https://vvmlist.github.io/): vulnerable virtual machine list is a list of vulnerable vms with their attributes.
- Nelson Brito's [Source](https://github.com/nbrito/source): This repository is a collection of information, code and/or tool, which I've released and/or presented in some of the most notorious conferences, helping the audience to study and understand some cybersecurity related topics.
- (pt-br) [PwnLab: init](https://lcesteves.wordpress.com/2018/11/24/pwnlab-init-writeup/)
- [Mamont's open FTP Index](http://www.mmnt.net/): a lot of open FTPs!!!
- [fuzz.txt](https://github.com/Bo0oM/fuzz.txt): Potentially dangerous files
- [Free Training: New Certified Learning Paths](https://blog.qualys.com/news/2019/03/18/free-training-new-certified-learning-paths): The Qualys Training team is eager to share all of the recent additions to our free training program, as well as provide insight into what is coming in 2019. You can expect to see regular updates as we continue to improve our training offerings!
- [Daily Information Security Podcast ("StormCast")](https://isc.sans.edu/podcast.html)
- [Hackerrank](https://github.com/AnuragAnalog/hackerrank): Contains codes for some of the solutions to Hacker-rank problems
- [I may have found Omega Weapon: One Powerful, Terrifying Monster Forming the Upper Reaches of Another, Much More Powerful & Terrifying Monster](https://medium.com/@hackermaderas/the-beginning-of-one-hackers-thoroughly-referenced-evidenced-osint-investigation-of-clearview-ai-1aa2e9109492). #CyberpunkisNow is a project producing Digital Privacy/Anonymity, Counter-Surveillance, Hacking, Technology, Information Security/Cyber Security, Science & Open Source Intelligence content meant to educate, establish/maintain a public dialogue & create awareness regarding the ways technology continues to permeate civilization.
- [Exodus Research Community](https://rsp.exodusintel.com/)
- [2021 Annual Threat Assessment](https://www.dni.gov/files/ODNI/documents/assessments/ATA-2021-Unclassified-Report.pdf) of the us intelligence community.
- [Hamid's Bookmarks](https://github.com/Hamid-K/bookmarks)
- DARKNET DIARIES: [EP 67: THE BIG HOUSE](https://darknetdiaries.com/episode/67/)
- [Wrong Secrets](https://github.com/commjoen/wrongsecrets): Examples with how to not use secrets.
- [Vulnserver](https://github.com/stephenbradshaw/vulnserver): Vulnerable server used for learning software exploitation.

---

### Other Repos

- [mubix](https://github.com/mubix/repos).
- Some [list](lists/security-projects.md) of security projects
- [hacking-tutorials](https://github.com/maestron/hacking-tutorials)
- [my-infosec-awesome](https://github.com/pe3zx/my-infosec-awesome).
- [Cybersecurity](https://github.com/Berkanktk/CyberSecurity): A collection of essential and foundational cybersecurity knowledge, thoughtfully organized for easy comprehension.

---

## Contributing

Please read [CONTRIBUTING](CONTRIBUTING.md) before opening a pull request. Repo tasks are tracked in [PROGRESS](PROGRESS.md).
