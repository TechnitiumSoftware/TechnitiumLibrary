/*
Technitium Library
Copyright (C) 2026  Shreyas Zare (shreyas@technitium.com)

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.

*/

using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using TechnitiumLibrary.Net.Dns.ClientConnection;
using TechnitiumLibrary.Net.Dns.Dnssec;
using TechnitiumLibrary.Net.Dns.EDnsOptions;
using TechnitiumLibrary.Net.Dns.ResourceRecords;
using TechnitiumLibrary.Net.Proxy;

namespace TechnitiumLibrary.Net.Dns
{
    public enum DnsTransportProtocol : byte
    {
        Udp = 0,
        Tcp = 1,
        Tls = 2, //RFC-7858
        Https = 3, //RFC-8484
        HttpsJson = 4, //Google
        Quic = 5, //RFC 9250
        UdpProxy = 253, //PROXY Protocol over UDP
        TcpProxy = 254 //PROXY Protocol over TCP
    }

    public enum IPv6Mode : byte
    {
        Disabled = 0,
        Enabled = 1,
        Preferred = 2
    }

    public class DnsClient : IDnsClient
    {
        #region variables

        static IReadOnlyList<NameServerAddress> IPv4_ROOT_HINTS;
        static IReadOnlyList<NameServerAddress> IPv6_ROOT_HINTS;

        static IReadOnlyList<DnsResourceRecord> ROOT_TRUST_ANCHORS;

        readonly static IdnMapping _idnMapping = new IdnMapping() { AllowUnassigned = true };
        readonly static Comparer<NameServerAddress> _compareNameServersToPreferIPv4Comparer = Comparer<NameServerAddress>.Create(CompareNameServersToPreferIPv4);
        readonly static Comparer<NameServerAddress> _compareNameServersToPreferIPv6Comparer = Comparer<NameServerAddress>.Create(CompareNameServersToPreferIPv6);

        const int MAX_DELEGATION_HOPS = 16; //max NS referrals to follow
        internal const int MAX_CNAME_HOPS = 16; //max CNAMEs to follow
        const int MAX_NS_TO_QUERY_PER_REFERRAL = 8; //max NS to query per referral response to mitigate NRDelegationAttack and NXNSAttack
        const int MAX_ASYNC_NS_RESOLUTIONS_PER_REFERRAL = 4; //max NS domain names to resolve async (async NS Resolution feature) per referral response
        const int MAX_OUTBOUND_REQUESTS = 100; //max outbound requests per resolution
        internal const int MAX_NSEC3_ITERATIONS = 100; //max iterations allowed for NSEC3 [RFC 9276]

        //CVE-2023-50387 KeyTrap mitigation
        const int KEY_TRAP_MAX_KEY_TAG_COLLISIONS = 4; //HashTrap mitigation by limiting key collisions
        const int KEY_TRAP_MAX_CRYPTO_FAILURES = 4; //mitigation by limiting cryptographic failures per resolution
        const int KEY_TRAP_MAX_RRSET_VALIDATIONS_PER_SUSPENSION = 8; //task will suspend after max RRSET validations
        const int KEY_TRAP_MAX_RRSET_VALIDATION_SUSPENSIONS = 16; //task will stop RRSET validation after max suspensions for the resolution

        //CVE-2023-50868 NSEC3 closest encloser proof DoS mitigation
        const int NSEC3_MAX_HASHES_PER_SUSPENSION = 8; //task will suspend after max NSEC3 compute hash calls
        const int NSEC3_MAX_SUSPENSIONS = 16; //task will stop NSEC3 proof validation after max suspensions for the resolution

        const int NS_RESOLUTION_TIMEOUT = 60000;

        readonly IReadOnlyList<NameServerAddress> _servers;

        IDnsCache? _cache;
        NetProxy? _proxy;
        IPv6Mode _ipv6Mode;
        ushort _udpPayloadSize = DnsDatagram.EDNS_DEFAULT_UDP_PAYLOAD_SIZE;
        bool _randomizeName;
        bool _dnssecValidation;
        bool _nameServerIdentifier;
        NetworkAddress? _eDnsClientSubnet;
        bool _advancedForwardingClientSubnet; //this feature is used by Advanced Forwarding app to cache response per network group
        string? _conditionalForwardingZoneCut;
        int _retries = 2;
        int _timeout = 2000;
        int _concurrency = 2;

        Dictionary<string, IReadOnlyList<DnsResourceRecord>>? _trustAnchors;

        #endregion

        #region constructor

        static DnsClient()
        {
            //set default root hints
            IPv4_ROOT_HINTS =
            [
                new NameServerAddress("a.root-servers.net", IPAddress.Parse("198.41.0.4")), //VeriSign, Inc.
                new NameServerAddress("b.root-servers.net", IPAddress.Parse("170.247.170.2")), //University of Southern California (ISI)
                new NameServerAddress("c.root-servers.net", IPAddress.Parse("192.33.4.12")), //Cogent Communications
                new NameServerAddress("d.root-servers.net", IPAddress.Parse("199.7.91.13")), //University of Maryland
                new NameServerAddress("e.root-servers.net", IPAddress.Parse("192.203.230.10")), //NASA (Ames Research Center)
                new NameServerAddress("f.root-servers.net", IPAddress.Parse("192.5.5.241")), //Internet Systems Consortium, Inc.
                new NameServerAddress("g.root-servers.net", IPAddress.Parse("192.112.36.4")), //US Department of Defense (NIC)
                new NameServerAddress("h.root-servers.net", IPAddress.Parse("198.97.190.53")), //US Army (Research Lab)
                new NameServerAddress("i.root-servers.net", IPAddress.Parse("192.36.148.17")), //Netnod
                new NameServerAddress("j.root-servers.net", IPAddress.Parse("192.58.128.30")), //VeriSign, Inc.
                new NameServerAddress("k.root-servers.net", IPAddress.Parse("193.0.14.129")), //RIPE NCC
                new NameServerAddress("l.root-servers.net", IPAddress.Parse("199.7.83.42")), //ICANN
                new NameServerAddress("m.root-servers.net", IPAddress.Parse("202.12.27.33")) //WIDE Project
            ];

            IPv6_ROOT_HINTS =
            [
                new NameServerAddress("a.root-servers.net", IPAddress.Parse("2001:503:ba3e::2:30")), //VeriSign, Inc.
                new NameServerAddress("b.root-servers.net", IPAddress.Parse("2801:1b8:10::b")), //University of Southern California (ISI)
                new NameServerAddress("c.root-servers.net", IPAddress.Parse("2001:500:2::c")), //Cogent Communications
                new NameServerAddress("d.root-servers.net", IPAddress.Parse("2001:500:2d::d")), //University of Maryland
                new NameServerAddress("e.root-servers.net", IPAddress.Parse("2001:500:a8::e")), //NASA (Ames Research Center)
                new NameServerAddress("f.root-servers.net", IPAddress.Parse("2001:500:2f::f")), //Internet Systems Consortium, Inc.
                new NameServerAddress("g.root-servers.net", IPAddress.Parse("2001:500:12::d0d")), //US Department of Defense (NIC)
                new NameServerAddress("h.root-servers.net", IPAddress.Parse("2001:500:1::53")), //US Army (Research Lab)
                new NameServerAddress("i.root-servers.net", IPAddress.Parse("2001:7fe::53")), //Netnod
                new NameServerAddress("j.root-servers.net", IPAddress.Parse("2001:503:c27::2:30")), //VeriSign, Inc.
                new NameServerAddress("k.root-servers.net", IPAddress.Parse("2001:7fd::1")), //RIPE NCC
                new NameServerAddress("l.root-servers.net", IPAddress.Parse("2001:500:9f::42")), //ICANN
                new NameServerAddress("m.root-servers.net", IPAddress.Parse("2001:dc3::35")) //WIDE Project
            ];

            //set default root trust anchors
            ROOT_TRUST_ANCHORS =
            [
                new DnsResourceRecord("", DnsResourceRecordType.DS, DnsClass.IN, 0, new DnsDSRecordData(20326, DnssecAlgorithm.RSASHA256, DnssecDigestType.SHA256, Convert.FromHexString("E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"))),
                new DnsResourceRecord("", DnsResourceRecordType.DS, DnsClass.IN, 0, new DnsDSRecordData(38696, DnssecAlgorithm.RSASHA256, DnssecDigestType.SHA256, Convert.FromHexString("683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16")))
            ];

            //load root hints file async
            _ = Task.Run(ReloadRootHintsAsync);

            //load root trust anchors file
            try
            {
                ReloadRootTrustAnchors();
            }
            catch
            { }
        }

#pragma warning disable CS8618 // Non-nullable field must contain a non-null value when exiting constructor. Consider adding the 'required' modifier or declaring as nullable.
        protected DnsClient()
        { }
#pragma warning restore CS8618 // Non-nullable field must contain a non-null value when exiting constructor. Consider adding the 'required' modifier or declaring as nullable.

        public DnsClient(Uri dohEndPoint)
        {
            _servers = [new NameServerAddress(dohEndPoint)];
        }

        public DnsClient(Uri[] dohEndPoints)
        {
            if (dohEndPoints.Length == 0)
                throw new DnsClientException("At least one name server must be available for DnsClient.");

            NameServerAddress[] servers = new NameServerAddress[dohEndPoints.Length];

            for (int i = 0; i < dohEndPoints.Length; i++)
                servers[i] = new NameServerAddress(dohEndPoints[i]);

            _servers = servers;
        }

        public DnsClient(IPv6Mode ipv6Mode = IPv6Mode.Disabled)
        {
            _ipv6Mode = ipv6Mode;

            IReadOnlyList<IPAddress> systemDnsServers = GetSystemDnsServers(_ipv6Mode);
            if (systemDnsServers.Count == 0)
                throw new DnsClientException("No DNS servers were found configured on this system.");

            NameServerAddress[] servers = new NameServerAddress[systemDnsServers.Count];

            for (int i = 0; i < systemDnsServers.Count; i++)
                servers[i] = new NameServerAddress(systemDnsServers[i]);

            _servers = servers;
        }

        public DnsClient(IPAddress[] servers)
        {
            if (servers.Length == 0)
                throw new DnsClientException("At least one name server must be available for DnsClient.");

            NameServerAddress[] nameServers = new NameServerAddress[servers.Length];

            for (int i = 0; i < servers.Length; i++)
                nameServers[i] = new NameServerAddress(servers[i]);

            _servers = nameServers;
        }

        public DnsClient(IPAddress server)
            : this(new NameServerAddress(server))
        { }

        public DnsClient(EndPoint server)
            : this(new NameServerAddress(server))
        { }

        public DnsClient(string addresses)
            : this(addresses.Split(NameServerAddress.Parse, ','))
        { }

        public DnsClient(params string[] addresses)
            : this(addresses.Convert(NameServerAddress.Parse))
        { }

        public DnsClient(string address, DnsTransportProtocol protocol)
            : this(NameServerAddress.Parse(address, protocol))
        { }

        public DnsClient(NameServerAddress server)
        {
            _servers = [server];
        }

        public DnsClient(params NameServerAddress[] servers)
        {
            if (servers.Length == 0)
                throw new DnsClientException("At least one name server must be available for DnsClient.");

            _servers = servers;
        }

        public DnsClient(IReadOnlyList<NameServerAddress> servers)
        {
            if (servers.Count == 0)
                throw new DnsClientException("At least one name server must be available for DnsClient.");

            _servers = servers;
        }

        #endregion

        #region static

        public static async Task ReloadRootHintsAsync()
        {
            string rootHintsFile = Path.Combine(Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? "", "named.root");
            if (!File.Exists(rootHintsFile))
                return;

            List<DnsResourceRecord> rootZoneRecords = await ZoneFile.ReadZoneFileFromAsync(rootHintsFile);

            List<NameServerAddress> ipv4RootHints = new List<NameServerAddress>(13);
            List<NameServerAddress> ipv6RootHints = new List<NameServerAddress>(13);

            foreach (DnsResourceRecord nsRecord in rootZoneRecords)
            {
                if (nsRecord.Type != DnsResourceRecordType.NS)
                    continue;

                if (nsRecord.Name.Length != 0)
                    continue;

                string name = (nsRecord.RDATA as DnsNSRecordData)!.NameServer.ToLowerInvariant();

                foreach (DnsResourceRecord record in rootZoneRecords)
                {
                    switch (record.Type)
                    {
                        case DnsResourceRecordType.A:
                            if (name.Equals(record.Name, StringComparison.OrdinalIgnoreCase))
                                ipv4RootHints.Add(new NameServerAddress(name, (record.RDATA as DnsARecordData)!.Address));

                            break;

                        case DnsResourceRecordType.AAAA:
                            if (name.Equals(record.Name, StringComparison.OrdinalIgnoreCase))
                                ipv6RootHints.Add(new NameServerAddress(name, (record.RDATA as DnsAAAARecordData)!.Address));

                            break;
                    }
                }
            }

            IPv4_ROOT_HINTS = ipv4RootHints;
            IPv6_ROOT_HINTS = ipv6RootHints;
        }

        public static void ReloadRootTrustAnchors()
        {
            string rootTrustXmlFile = Path.Combine(Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location) ?? "", "root-anchors.xml");

            XmlDocument rootTrustXml = new XmlDocument();
            rootTrustXml.Load(rootTrustXmlFile);

            XmlNamespaceManager nsMgr = new XmlNamespaceManager(rootTrustXml.NameTable);
            XmlNodeList? nodeList = rootTrustXml.SelectNodes("//TrustAnchor/KeyDigest", nsMgr);
            if (nodeList is null)
                return;

            const string dateFormat = "yyyy-MM-ddTHH:mm:sszzz";
            List<DnsResourceRecord> rootTrustAnchors = new List<DnsResourceRecord>();

            foreach (XmlNode keyDigestNode in nodeList)
            {
                DateTime validFrom = DateTime.MinValue;
                DateTime validUntil = DateTime.MinValue;

                XmlAttributeCollection? attributes = keyDigestNode.Attributes;
                if (attributes is not null)
                {
                    foreach (XmlAttribute attribute in attributes)
                    {
                        switch (attribute.Name)
                        {
                            case "validFrom":
                                validFrom = DateTime.ParseExact(attribute.Value, dateFormat, CultureInfo.InvariantCulture);
                                break;

                            case "validUntil":
                                validUntil = DateTime.ParseExact(attribute.Value, dateFormat, CultureInfo.InvariantCulture);
                                break;
                        }
                    }
                }

                if ((validFrom != DateTime.MinValue) && (validFrom > DateTime.UtcNow))
                    continue;

                if ((validUntil != DateTime.MinValue) && (validUntil < DateTime.UtcNow))
                    continue;

                ushort keyTag = 0;
                DnssecAlgorithm algorithm = DnssecAlgorithm.Unknown;
                DnssecDigestType digestType = DnssecDigestType.Unknown;
                string? digest = null;

                foreach (XmlNode childNode in keyDigestNode.ChildNodes)
                {
                    switch (childNode.Name.ToLowerInvariant())
                    {
                        case "keytag":
                            keyTag = ushort.Parse(childNode.InnerText);
                            break;

                        case "algorithm":
                            algorithm = (DnssecAlgorithm)byte.Parse(childNode.InnerText);
                            break;

                        case "digesttype":
                            digestType = (DnssecDigestType)byte.Parse(childNode.InnerText);
                            break;

                        case "digest":
                            digest = childNode.InnerText;
                            break;
                    }
                }

                if ((keyTag == 0) || (algorithm == DnssecAlgorithm.Unknown) || (digestType == DnssecDigestType.Unknown) || string.IsNullOrWhiteSpace(digest))
                    continue;

                rootTrustAnchors.Add(new DnsResourceRecord("", DnsResourceRecordType.DS, DnsClass.IN, 0, new DnsDSRecordData(keyTag, algorithm, digestType, Convert.FromHexString(digest))));
            }

            if (rootTrustAnchors.Count > 0)
                ROOT_TRUST_ANCHORS = rootTrustAnchors;
        }

        public static async Task<DnsDatagram> RecursiveResolveAsync(DnsQuestionRecord question, IDnsCache? cache = null, NetProxy? proxy = null, IPv6Mode ipv6Mode = IPv6Mode.Disabled, ushort udpPayloadSize = DnsDatagram.EDNS_DEFAULT_UDP_PAYLOAD_SIZE, bool randomizeName = false, bool qnameMinimization = false, bool dnssecValidation = false, NetworkAddress? eDnsClientSubnet = null, int retries = 2, int timeout = 2000, int concurrency = 2, int maxStackCount = 16, bool minimalResponse = false, bool asyncNsResolution = false, List<DnsDatagram>? rawResponses = null, ResolverContext? context = null, CancellationToken cancellationToken = default)
        {
            if ((udpPayloadSize < 512) && (dnssecValidation || (eDnsClientSubnet is not null)))
                throw new ArgumentOutOfRangeException(nameof(udpPayloadSize), "EDNS cannot be disabled by setting UDP payload size to less than 512 when DNSSEC validation or EDNS Client Subnet is enabled.");

            if (context is null)
                context = new ResolverContext();

            EDnsOption[]? eDnsClientSubnetOption = eDnsClientSubnet is null ? null : [EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(eDnsClientSubnet)];

            if (cache is null)
                cache = new DnsCache();

            if (qnameMinimization)
            {
                question = question.Clone(); //clone question so that original object is not affected
                question.ZoneCut = ""; //enable QNAME minimization by setting zone cut to <root>
            }

            List<EDnsExtendedDnsErrorOptionData> extendedDnsErrors = new List<EDnsExtendedDnsErrorOptionData>();

            //async resolve all name servers
            HashSet<string>? asyncNsResolutionTasks = null;

            if (asyncNsResolution)
                asyncNsResolutionTasks = new HashSet<string>();

            void QueueForAsyncNsResolution(List<NameServerAddress> nextNameServers)
            {
                int maxNsResolutions = Math.Min(nextNameServers.Count, MAX_ASYNC_NS_RESOLUTIONS_PER_REFERRAL);

                foreach (NameServerAddress nextNameServer in nextNameServers)
                {
                    if (nextNameServer.IPEndPoint is null)
                    {
                        if (asyncNsResolutionTasks!.Add(nextNameServer.DomainEndPoint!.Address.ToLowerInvariant()))
                        {
                            maxNsResolutions--;

                            if (maxNsResolutions < 1)
                                break;
                        }
                    }
                }
            }

            void TriggerNsResolution()
            {
                if (!asyncNsResolution || (asyncNsResolutionTasks!.Count == 0))
                    return;

                _ = Task.Factory.StartNew(delegate ()
                {
                    return TaskExtensions.TimeoutAsync(async delegate (CancellationToken cancellationToken1)
                    {
                        List<Task> tasks = new List<Task>();

                        foreach (string nsDomain in asyncNsResolutionTasks)
                        {
                            if (ipv6Mode != IPv6Mode.Disabled)
                                tasks.Add(RecursiveResolveAsync(new DnsQuestionRecord(nsDomain, DnsResourceRecordType.AAAA, DnsClass.IN), cache, proxy, ipv6Mode, udpPayloadSize, randomizeName, qnameMinimization, dnssecValidation, null, retries, timeout, concurrency, maxStackCount, context: context, cancellationToken: cancellationToken1));

                            tasks.Add(RecursiveResolveAsync(new DnsQuestionRecord(nsDomain, DnsResourceRecordType.A, DnsClass.IN), cache, proxy, ipv6Mode, udpPayloadSize, randomizeName, qnameMinimization, dnssecValidation, null, retries, timeout, concurrency, maxStackCount, context: context, cancellationToken: cancellationToken1));
                        }

                        await Task.WhenAll(tasks);
                    }, NS_RESOLUTION_TIMEOUT, CancellationToken.None);
                }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Current);
            }

            //main stack
            Stack<ResolverData> resolverStack = new Stack<ResolverData>();

            //current stack variables
            string zoneCut = null!;
            bool dnssecValidationState = dnssecValidation;
            IReadOnlyList<DnsResourceRecord>? lastDSRecords = dnssecValidation ? ROOT_TRUST_ANCHORS : null;
            IList<NameServerAddress> nameServers = null!;
            int nameServerIndex = 0;
            int referralLimit = 0;
            int hopCount = 0;
            DnsDatagram? lastResponse = null;
            Exception? lastException = null;

            void PushStack(string nextQName, DnsResourceRecordType nextQType)
            {
                resolverStack.Push(new ResolverData(question, zoneCut, dnssecValidationState, lastDSRecords, nameServers, nameServerIndex, referralLimit, hopCount, lastResponse, lastException));

                question = new DnsQuestionRecord(nextQName, nextQType, question.Class);

                if (qnameMinimization)
                    question.ZoneCut = ""; //enable QNAME minimization by setting zone cut to <root>

                zoneCut = null!; //find zone cut in stack loop
                dnssecValidationState = dnssecValidation;
                lastDSRecords = dnssecValidation ? ROOT_TRUST_ANCHORS : null;
                nameServers = null!;
                nameServerIndex = 0;
                referralLimit = 0;
                hopCount = 0;
                lastResponse = null;
                lastException = null;
            }

            void PopStack()
            {
                ResolverData data = resolverStack.Pop();

                question = data.Question;
                zoneCut = data.ZoneCut;
                dnssecValidationState = data.DnssecValidationState;
                lastDSRecords = data.LastDSRecords;
                nameServers = data.NameServers;
                nameServerIndex = data.NameServerIndex;
                referralLimit = data.ReferralLimit;
                hopCount = data.HopCount;
                lastResponse = data.LastResponse;

                if (data.LastException is not null) //preserve last exception across stack
                    lastException = data.LastException;
            }

            void InspectCacheNameServersForLoops(List<NameServerAddress> cacheNameServers)
            {
                bool allCacheNameServersHaveGlue = true;

                foreach (NameServerAddress cacheNameServer in cacheNameServers)
                {
                    if (cacheNameServer.IsIPEndPointStale)
                    {
                        allCacheNameServersHaveGlue = false;
                        break;
                    }
                }

                if (allCacheNameServersHaveGlue)
                    return; //no inspection needed since all cache name servers have a glue record

                //inspect stack to see if the name servers returned by cache have repeated to avoid stack overflow
                foreach (ResolverData stack in resolverStack)
                {
                    foreach (NameServerAddress stackNameServer in stack.NameServers)
                    {
                        if (cacheNameServers.Contains(stackNameServer))
                        {
                            //one of name servers returned by cache already exists in stack; so dont use these set of name servers from cache
                            cacheNameServers.Clear();
                            return;
                        }
                    }
                }
            }

            async Task<List<NameServerAddress>> ResolveNameServerAddressesFromCacheAsync(List<NameServerAddress> nameServers)
            {
                List<NameServerAddress> newNameServers = new List<NameServerAddress>(ipv6Mode != IPv6Mode.Disabled ? nameServers.Count * 2 : nameServers.Count);

                foreach (NameServerAddress nameServer in nameServers)
                {
                    if (nameServer.IPEndPoint is not null)
                    {
                        newNameServers.Add(nameServer);
                        continue;
                    }

                    bool resolved = false;

                    if (ipv6Mode != IPv6Mode.Disabled)
                    {
                        DnsDatagram cacheRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(nameServer.DomainEndPoint!.Address, DnsResourceRecordType.AAAA, DnsClass.IN)]);
                        DnsDatagram? cacheResponse = await cache.QueryAsync(cacheRequest);
                        if ((cacheResponse is not null) && (cacheResponse.Answer.Count > 0) && (cacheResponse.Answer[0].Type == DnsResourceRecordType.AAAA))
                        {
                            resolved = true;
                            newNameServers.Add(nameServer.Clone((cacheResponse.Answer[0].RDATA as DnsAAAARecordData)!.Address));
                        }
                    }

                    {
                        DnsDatagram cacheRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(nameServer.DomainEndPoint!.Address, DnsResourceRecordType.A, DnsClass.IN)]);
                        DnsDatagram? cacheResponse = await cache.QueryAsync(cacheRequest);
                        if ((cacheResponse is not null) && (cacheResponse.Answer.Count > 0) && (cacheResponse.Answer[0].Type == DnsResourceRecordType.A))
                        {
                            resolved = true;
                            newNameServers.Add(nameServer.Clone((cacheResponse.Answer[0].RDATA as DnsARecordData)!.Address));
                        }
                    }

                    if (!resolved)
                        newNameServers.Add(nameServer);
                }

                return newNameServers;
            }

            while (true) //stack loop
            {
                if (resolverStack.Count > maxStackCount)
                {
                    while (resolverStack.Count > 0)
                    {
                        PopStack();
                    }

                    //cache this as failure
                    DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, [question]);

                    if (extendedDnsErrors.Count > 0)
                        failureResponse.AddDnsClientExtendedErrors(extendedDnsErrors);

                    failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.ResolverLimitReached, "Resolver limit reached (MaxStackCount) for " + question.ToString() + " at delegation " + zoneCut + ".");

                    if (eDnsClientSubnet is not null)
                        failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(eDnsClientSubnet.PrefixLength, eDnsClientSubnet.PrefixLength, eDnsClientSubnet.Address));

                    cache.CacheResponse(failureResponse);

                    throw new DnsClientResolverLimitReachedException("DnsClient failed to recursively resolve the request '" + question.ToString() + "': Resolver limit reached (MaxStackCount) at delegation " + zoneCut + ".", lastException);
                }

                //query cache
                {
                    //query cache without CD flag to not get response from "bad cache" and DO flag, if validation is enabled, to get DNSSEC records for correctly reading DS from response
                    DnsQuestionRecord cacheQuestion = new DnsQuestionRecord(question.Name, question.Type, question.Class, false); //use cloned question for querying cache so that QNAME minimization is disabled and does not cause queries being sent for minimized name due to conditional forwarding at DNS server
                    DnsDatagram cacheRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [cacheQuestion], null, null, null, udpPayloadSize, dnssecValidation ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, resolverStack.Count == 0 ? eDnsClientSubnetOption : null);
                    DnsDatagram? cacheResponse = await cache.QueryAsync(cacheRequest, findClosestNameServers: true);
                    if (cacheResponse is not null)
                    {
                        extendedDnsErrors.AddRange(cacheResponse.DnsClientExtendedErrors);

                        switch (cacheResponse.RCODE)
                        {
                            case DnsResponseCode.NoError:
                                {
                                    if (cacheResponse.Answer.Count > 0)
                                    {
                                        if (resolverStack.Count == 0)
                                        {
                                            return cacheResponse;
                                        }
                                        else
                                        {
                                            bool found = false;

                                            for (int i = 0; i < cacheResponse.Answer.Count; i++)
                                            {
                                                DnsResourceRecord answer = cacheResponse.Answer[i];
                                                switch (answer.Type)
                                                {
                                                    case DnsResourceRecordType.AAAA:
                                                        found = true;
                                                        PopStack();
                                                        nameServers![nameServerIndex] = nameServers[nameServerIndex].Clone((answer.RDATA as DnsAAAARecordData)!.Address);

                                                        //check for additional addresses and add name server entry at the end of the list to allow retrying with existing name servers in the ordered list
                                                        for (int j = i + 1; j < cacheResponse.Answer.Count; j++)
                                                        {
                                                            answer = cacheResponse.Answer[j];
                                                            if (answer.Type == DnsResourceRecordType.AAAA)
                                                            {
                                                                nameServers.Add(nameServers[nameServerIndex].Clone((answer.RDATA as DnsAAAARecordData)!.Address));

                                                                if (referralLimit < MAX_NS_TO_QUERY_PER_REFERRAL)
                                                                    referralLimit++; //increase to allow querying since within max referral limit
                                                            }
                                                        }

                                                        break;

                                                    case DnsResourceRecordType.A:
                                                        found = true;
                                                        PopStack();
                                                        nameServers![nameServerIndex] = nameServers[nameServerIndex].Clone((answer.RDATA as DnsARecordData)!.Address);

                                                        //check for additional addresses and add name server entry at the end of the list to allow retrying with existing name servers in the ordered list
                                                        for (int j = i + 1; j < cacheResponse.Answer.Count; j++)
                                                        {
                                                            answer = cacheResponse.Answer[j];
                                                            if (answer.Type == DnsResourceRecordType.A)
                                                            {
                                                                nameServers.Add(nameServers[nameServerIndex].Clone((answer.RDATA as DnsARecordData)!.Address));

                                                                if (referralLimit < MAX_NS_TO_QUERY_PER_REFERRAL)
                                                                    referralLimit++; //increase to allow querying since within max referral limit
                                                            }
                                                        }

                                                        break;

                                                    case DnsResourceRecordType.DS:
                                                        found = true;

                                                        Tuple<bool, IReadOnlyList<DnsResourceRecord>?> tupleCacheDSRecords = await TryGetDSFromResponseAsync(cacheResponse, cacheResponse.Question[0].Name, context);
                                                        if (!tupleCacheDSRecords.Item1)
                                                            throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to unable to find DS records for owner name: " + cacheResponse.Question[0].Name.ToLowerInvariant(), cacheResponse);

                                                        IReadOnlyList<DnsResourceRecord>? cacheDSRecords = tupleCacheDSRecords.Item2;

                                                        extendedDnsErrors.AddRange(cacheResponse.DnsClientExtendedErrors);

                                                        PopStack();

                                                        if (cacheDSRecords is null)
                                                        {
                                                            //zone is unsigned
                                                            //disabling DNSSEC validation
                                                            dnssecValidationState = false;
                                                            lastDSRecords = null;
                                                        }
                                                        else if (cacheDSRecords.Count > 0)
                                                        {
                                                            lastDSRecords = cacheDSRecords;
                                                        }
                                                        break;
                                                }

                                                if (found)
                                                    break;
                                            }

                                            //proceed to resolver loop
                                        }
                                    }
                                    else if (cacheResponse.Authority.Count > 0)
                                    {
                                        DnsResourceRecord? firstAuthority = cacheResponse.FindFirstAuthorityRecord();

                                        if (firstAuthority!.Type == DnsResourceRecordType.SOA)
                                        {
                                            if (resolverStack.Count == 0)
                                            {
                                                return cacheResponse;
                                            }
                                            else
                                            {
                                                //NO DATA - domain does not resolve 
                                                DnsQuestionRecord lastQuestion = cacheResponse.Question[0];
                                                PopStack();

                                                switch (lastQuestion.Type)
                                                {
                                                    case DnsResourceRecordType.A:
                                                    case DnsResourceRecordType.AAAA:
                                                        //didnt find IP for current name server; try next name server
                                                        nameServerIndex++; //increment to skip current name server
                                                        extendedDnsErrors.Add(new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Failed to resolve name server " + lastQuestion.Name.ToLowerInvariant() + " at delegation " + zoneCut + "."));
                                                        break;

                                                    case DnsResourceRecordType.DS:
                                                        //DS does not exists so the zone is unsigned
                                                        //disabling DNSSEC validation
                                                        dnssecValidationState = false;
                                                        lastDSRecords = null;
                                                        break;
                                                }

                                                //proceed to resolver loop
                                            }
                                        }
                                        else
                                        {
                                            string nextZoneCut = null!;
                                            bool nextDnssecValidationState = dnssecValidationState;
                                            IReadOnlyList<DnsResourceRecord>? nextDSRecords = lastDSRecords;
                                            List<NameServerAddress> nextNameServers;

                                            nextNameServers = NameServerAddress.GetNameServersFromResponse(cacheResponse, ipv6Mode, false);
                                            InspectCacheNameServersForLoops(nextNameServers);

                                            if (nextNameServers.Count > 0)
                                            {
                                                //found name servers from response
                                                nextZoneCut = firstAuthority.Name;

                                                if (dnssecValidationState)
                                                {
                                                    Tuple<bool, IReadOnlyList<DnsResourceRecord>?> tupleCacheDsRecords = await TryGetDSFromResponseAsync(cacheResponse, nextZoneCut, context);
                                                    if (tupleCacheDsRecords.Item1)
                                                    {
                                                        IReadOnlyList<DnsResourceRecord>? cacheDsRecords = tupleCacheDsRecords.Item2;

                                                        extendedDnsErrors.AddRange(cacheResponse.DnsClientExtendedErrors);

                                                        //get DS records from response
                                                        if (cacheDsRecords is null)
                                                        {
                                                            //disabling DNSSEC validation
                                                            nextDnssecValidationState = false;
                                                            nextDSRecords = null;
                                                        }
                                                        else if (cacheDsRecords.Count > 0)
                                                        {
                                                            //found DS records in cache
                                                            nextDSRecords = cacheDsRecords;
                                                        }
                                                    }
                                                }
                                            }
                                            else
                                            {
                                                //didnt find NS from response
                                                //find name servers with glue from cache for closest parent zone
                                                string currentDomain = question.Name;

                                                while (true)
                                                {
                                                    //get parent domain
                                                    int i = currentDomain.IndexOf('.');
                                                    if (i < 0)
                                                        break;

                                                    currentDomain = currentDomain.Substring(i + 1);

                                                    //find name servers with glue; cannot find DS with this query
                                                    DnsDatagram? cachedNsResponse = await cache.QueryAsync(new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [new DnsQuestionRecord(currentDomain, DnsResourceRecordType.PARENT_NS, DnsClass.IN)]), findClosestNameServers: true);
                                                    if (cachedNsResponse is null)
                                                        continue;

                                                    nextNameServers = NameServerAddress.GetNameServersFromResponse(cachedNsResponse, ipv6Mode, false);
                                                    InspectCacheNameServersForLoops(nextNameServers);

                                                    if (nextNameServers.Count > 0)
                                                    {
                                                        //found NS for parent from cache
                                                        nextZoneCut = null!;

                                                        if (cachedNsResponse.Answer.Count > 0)
                                                        {
                                                            foreach (DnsResourceRecord record in cachedNsResponse.Answer)
                                                            {
                                                                if (record.Type == DnsResourceRecordType.NS)
                                                                {
                                                                    nextZoneCut = record.Name;
                                                                    break;
                                                                }
                                                            }
                                                        }

                                                        if ((nextZoneCut is null) && (cachedNsResponse.Authority.Count > 0))
                                                        {
                                                            foreach (DnsResourceRecord record in cachedNsResponse.Authority)
                                                            {
                                                                if (record.Type == DnsResourceRecordType.NS)
                                                                {
                                                                    nextZoneCut = record.Name;
                                                                    break;
                                                                }
                                                            }
                                                        }

                                                        if (nextZoneCut is null)
                                                            nextNameServers.Clear(); //cannot determine zone cut for these name servers; do not use them

                                                        break;
                                                    }
                                                }
                                            }

                                            if (nextNameServers.Count > 0)
                                            {
                                                //found NS and/or DS (or proof of no DS)
                                                bool prioritizeOnesWithIPAddress = asyncNsResolution || (resolverStack.Count > 0);

                                                if (question.ZoneCut is not null)
                                                    question.ZoneCut = nextZoneCut;

                                                zoneCut = nextZoneCut!;
                                                dnssecValidationState = nextDnssecValidationState;
                                                lastDSRecords = nextDSRecords;
                                                nameServers = GetOrderedNameServersToPreferPerformance(nextNameServers, prioritizeOnesWithIPAddress, ipv6Mode);
                                                nameServerIndex = 0;
                                                referralLimit = Math.Min(nameServers.Count, MAX_NS_TO_QUERY_PER_REFERRAL);
                                                lastResponse = null;

                                                //add to async NS resolution task list to improve future resolution performance and to ensure all NS records are resolved for ML selection algo to work on all of them
                                                if (asyncNsResolution)
                                                    QueueForAsyncNsResolution(nextNameServers);
                                            }
                                        }
                                    }
                                    else
                                    {
                                        //both answer and authority sections are empty
                                        if (resolverStack.Count == 0)
                                        {
                                            return cacheResponse;
                                        }
                                        else
                                        {
                                            //domain does not resolve
                                            DnsQuestionRecord lastQuestion = cacheResponse.Question[0];
                                            PopStack();

                                            switch (lastQuestion.Type)
                                            {
                                                case DnsResourceRecordType.A:
                                                case DnsResourceRecordType.AAAA:
                                                    //current name server domain does not resolve
                                                    nameServerIndex++; //increment to skip current name server
                                                    extendedDnsErrors.Add(new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Failed to resolve name server " + lastQuestion.Name.ToLowerInvariant() + " at delegation " + zoneCut + "."));
                                                    break;

                                                case DnsResourceRecordType.DS:
                                                    //DS does not resolve so cannot proceed
                                                    throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to unable to find DS records for owner name: " + lastQuestion.Name.ToLowerInvariant(), cacheResponse);
                                            }

                                            //proceed to resolver loop
                                        }
                                    }
                                }
                                break;

                            case DnsResponseCode.NxDomain:
                                {
                                    if (resolverStack.Count == 0)
                                    {
                                        return cacheResponse;
                                    }
                                    else
                                    {
                                        //domain does not exists
                                        DnsQuestionRecord lastQuestion = cacheResponse.Question[0];
                                        PopStack();

                                        switch (lastQuestion.Type)
                                        {
                                            case DnsResourceRecordType.A:
                                            case DnsResourceRecordType.AAAA:
                                                //current name server domain does not exists
                                                nameServerIndex++; //increment to skip current name server
                                                extendedDnsErrors.Add(new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Failed to resolve name server " + lastQuestion.Name.ToLowerInvariant() + " at delegation " + zoneCut + "."));
                                                break;

                                            case DnsResourceRecordType.DS:
                                                //DS does not exists so the zone is unsigned
                                                //disabling DNSSEC validation
                                                dnssecValidationState = false;
                                                lastDSRecords = null;
                                                break;
                                        }

                                        //proceed to resolver loop
                                        break;
                                    }
                                }

                            default:
                                {
                                    if (resolverStack.Count == 0)
                                    {
                                        return cacheResponse;
                                    }
                                    else
                                    {
                                        //domain does not resolve
                                        DnsQuestionRecord lastQuestion = cacheResponse.Question[0];
                                        PopStack();

                                        switch (lastQuestion.Type)
                                        {
                                            case DnsResourceRecordType.A:
                                            case DnsResourceRecordType.AAAA:
                                                //current name server domain does not resolve; try next name server
                                                nameServerIndex++; //increment to skip current name server
                                                extendedDnsErrors.Add(new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Failed to resolve name server " + lastQuestion.Name.ToLowerInvariant() + " at delegation " + zoneCut + "."));
                                                break;

                                            case DnsResourceRecordType.DS:
                                                //DS does not resolve so cannot proceed
                                                throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to unable to find DS records for owner name: " + lastQuestion.Name.ToLowerInvariant(), cacheResponse);
                                        }

                                        //proceed to resolver loop
                                        break;
                                    }
                                }
                        }
                    }
                }

                if ((nameServers is null) || (nameServers.Count == 0))
                {
                    zoneCut = "";
                    nameServers = await GetRootServersUsingRootHintsAsync(cache, proxy, ipv6Mode, udpPayloadSize, dnssecValidation, retries, timeout, concurrency, cancellationToken);
                    nameServerIndex = 0;
                    referralLimit = Math.Min(nameServers.Count, MAX_NS_TO_QUERY_PER_REFERRAL);
                    lastResponse = null;
                }

                while (true) //resolver loop
                {
                    if ((lastDSRecords is not null) && !lastDSRecords[0].Name.Equals(zoneCut, StringComparison.OrdinalIgnoreCase))
                    {
                        //find the DS for current zone cut recursively in next stack
                        PushStack(zoneCut!, DnsResourceRecordType.DS);
                        goto stackLoop;
                    }

                    //query name servers one by one upto referral limit
                    for (; nameServerIndex < referralLimit; nameServerIndex++) //try next server loop
                    {
                        cancellationToken.ThrowIfCancellationRequested();

                        int currentNameServerIndex = nameServerIndex;

                        //attempt to find name servers that are resolved for concurrent querying
                        List<NameServerAddress> resolvedNameServers = new List<NameServerAddress>(referralLimit - nameServerIndex);

                        for (int i = nameServerIndex; i < referralLimit; i++)
                        {
                            NameServerAddress nameServer = nameServers[i];

                            if (nameServer.IPEndPoint is null)
                                break;

                            resolvedNameServers.Add(nameServer);
                        }

                        DnsClient dnsClient;

                        if (resolvedNameServers.Count > 0)
                        {
                            //attempt to do concurrent requests to resolved name servers
                            nameServerIndex += resolvedNameServers.Count - 1; //set index to avoid querying these selected name servers again

                            //remove misconfigured name servers from the list for optimization
                            for (int i = resolvedNameServers.Count - 1; i > -1; i--)
                            {
                                if (resolvedNameServers[i].Metadata.IsMisconfigured)
                                {
                                    resolvedNameServers.RemoveAt(i);

                                    if (referralLimit < nameServers.Count)
                                        referralLimit++; //to allow using other names servers up to the limit
                                }
                            }

                            if (resolvedNameServers.Count == 0)
                                continue; //try next name server

                            dnsClient = new DnsClient(resolvedNameServers);
                            dnsClient._concurrency = concurrency;
                        }
                        else
                        {
                            //check for NS referral loops before attempting to resolve NS domain
                            bool foundNsLoop = false;

                            foreach (ResolverData stack in resolverStack)
                            {
                                if (stack.ZoneCut.Equals(zoneCut, StringComparison.OrdinalIgnoreCase))
                                {
                                    foundNsLoop = true;
                                    break;
                                }
                            }

                            if (foundNsLoop)
                            {
                                //mark all remaining name servers that ends with the same zone cut as misconfigured
                                for (int i = nameServerIndex; i < nameServers.Count; i++)
                                {
                                    if (nameServers[i].Host.EndsWith("." + zoneCut, StringComparison.OrdinalIgnoreCase))
                                        nameServers[i].Metadata.MarkMisconfigured();
                                }

                                //stop resolution for this stack
                                break;
                            }

                            //do sequential request to current name server after resolving it
                            NameServerAddress currentNameServer = nameServers[nameServerIndex];

                            if (currentNameServer.Metadata.IsMisconfigured)
                                continue; //try next name server

                            if (ipv6Mode != IPv6Mode.Disabled)
                            {
                                bool wasIPv4Attempted = false;
                                bool wasIPv6Attempted = false;

                                for (int i = 0; i < nameServerIndex; i++)
                                {
                                    NameServerAddress attemptedNameServer = nameServers[i];

                                    if (attemptedNameServer.DomainEndPoint!.Address.Equals(currentNameServer.DomainEndPoint!.Address, StringComparison.OrdinalIgnoreCase))
                                    {
                                        if (attemptedNameServer.IPEndPoint is null)
                                        {
                                            //AAAA resolution failed earlier
                                            wasIPv6Attempted = true;
                                            break;
                                        }

                                        switch (attemptedNameServer.IPEndPoint.AddressFamily)
                                        {
                                            case AddressFamily.InterNetwork:
                                                wasIPv4Attempted = true;
                                                break;

                                            case AddressFamily.InterNetworkV6:
                                                wasIPv6Attempted = true;
                                                break;
                                        }
                                    }

                                    if (wasIPv4Attempted && wasIPv6Attempted)
                                        break;
                                }

                                if (wasIPv6Attempted)
                                {
                                    PushStack(currentNameServer.DomainEndPoint!.Address, DnsResourceRecordType.A);
                                }
                                else
                                {
                                    if (!wasIPv4Attempted)
                                    {
                                        bool hasIPv4Entry = false;

                                        for (int i = nameServerIndex + 1; i < nameServers.Count; i++)
                                        {
                                            NameServerAddress nextNameServer = nameServers[i];

                                            if (nextNameServer.DomainEndPoint!.Address.Equals(currentNameServer.DomainEndPoint!.Address, StringComparison.OrdinalIgnoreCase))
                                            {
                                                hasIPv4Entry = true;
                                                break;
                                            }
                                        }

                                        if (!hasIPv4Entry)
                                        {
                                            switch (ipv6Mode)
                                            {
                                                case IPv6Mode.Enabled:
                                                    nameServers.Insert(nameServerIndex + 1, currentNameServer); //insert to allow immediate IPv4 address resolution attempt if needed
                                                    break;

                                                case IPv6Mode.Preferred:
                                                    if (nameServers.Count > MAX_NS_TO_QUERY_PER_REFERRAL + nameServerIndex)
                                                        nameServers.Insert(MAX_NS_TO_QUERY_PER_REFERRAL + nameServerIndex, currentNameServer); //insert to allow future IPv4 address resolution attempt if needed
                                                    else
                                                        nameServers.Add(currentNameServer); //add to allow future IPv4 address resolution attempt if needed

                                                    break;

                                                default:
                                                    throw new InvalidOperationException();
                                            }

                                            referralLimit++; //to allow using the added name server
                                        }
                                    }

                                    PushStack(currentNameServer.DomainEndPoint!.Address, DnsResourceRecordType.AAAA);
                                }
                            }
                            else
                            {
                                PushStack(currentNameServer.DomainEndPoint!.Address, DnsResourceRecordType.A);
                            }

                            goto stackLoop;
                        }

                        dnsClient._proxy = proxy;
                        dnsClient._randomizeName = randomizeName;
                        dnsClient._dnssecValidation = dnssecValidationState;
                        dnsClient._retries = retries;
                        dnsClient._timeout = timeout;

                        DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [question], null, null, null, udpPayloadSize, dnssecValidation ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, (resolverStack.Count == 0) && zoneCut.Contains('.') ? eDnsClientSubnetOption : null);
                        DnsDatagram response;

                        try
                        {
                            //use stack variables by value inside validate response delegate to avoid issues due to concurrency when values change
                            string currentZoneCut = zoneCut!;
                            IReadOnlyList<DnsResourceRecord> currentLastDSRecords = lastDSRecords!;

                            response = await dnsClient.InternalResolveAsync(request, async delegate (DnsDatagram response, CancellationToken cancellationToken1)
                            {
                                cancellationToken1.ThrowIfCancellationRequested();

                                rawResponses?.Add(response);

                                //sanitize response
                                response = SanitizeResponseAnswerForZoneCut(response, currentZoneCut); //sanitize answer section for zone cut before qname check since zone cut process can leave stray CNAME which can cause cname loop issue
                                response = SanitizeResponseAnswerForQName(response); //sanitize answer section for qname only after zone cut check
                                response = SanitizeResponseAuthorityForZoneCut(response, currentZoneCut); //sanitize authority section
                                response = SanitizeResponseAdditionalForZoneCut(response, currentZoneCut); //sanitize additional section

                                if (dnsClient._dnssecValidation)
                                {
                                    //dnssec validate response
                                    if (response.Metadata?.NameServer is not null)
                                    {
                                        //use new dns client to query the same name server that responded
                                        //this allows updating metadata for success/failure against the same name server
                                        DnsClient dnsClient1 = new DnsClient(response.Metadata.NameServer);

                                        dnsClient1._proxy = dnsClient._proxy;
                                        dnsClient1._randomizeName = dnsClient._randomizeName;
                                        dnsClient1._dnssecValidation = dnsClient._dnssecValidation;
                                        dnsClient1._retries = dnsClient._retries;
                                        dnsClient1._timeout = dnsClient._timeout;

                                        dnsClient = dnsClient1;
                                    }

                                    try
                                    {
                                        await DnssecValidateResponseAsync(response, currentLastDSRecords, dnsClient, cache, udpPayloadSize, context, cancellationToken1);
                                    }
                                    catch (DnsClientResponseDnssecValidationException ex)
                                    {
                                        if ((ex.Response.Question.Count > 0) && ex.Response.Question[0].Equals(question))
                                            throw; //validation failure for same question; throw same exception

                                        //validation failure for a different question; preserve current response in new exception
                                        response.AddDnsClientExtendedErrorsFrom(ex.Response);
                                        throw new DnsClientResponseDnssecValidationException(ex.Message, response, ex);
                                    }

                                    //sanitize response after DNSSEC validation
                                    response = SanitizeResponseAfterDnssecValidation(response);
                                }
                                else if (dnssecValidation)
                                {
                                    //set insecure status
                                    response.SetDnssecStatusForAllRecords(DnssecStatus.Insecure);
                                }
                                else
                                {
                                    //dnssec validation is disabled
                                    response.SetDnssecStatusForAllRecords(DnssecStatus.Disabled);
                                }

                                //check if referral response was received from the authoritative name server for the same zone cut
                                if ((response.RCODE == DnsResponseCode.NoError) && (response.Answer.Count == 0) && (response.Authority.Count > 0))
                                {
                                    foreach (DnsResourceRecord authorityRecord in response.Authority)
                                    {
                                        if ((authorityRecord.Type == DnsResourceRecordType.NS) && authorityRecord.Name.Equals(currentZoneCut, StringComparison.OrdinalIgnoreCase))
                                        {
                                            //found referral response with authority name servers that match the zone cut

                                            if (authorityRecord.Name.Contains('.')) //avoid marking root and TLD name servers
                                                response.Metadata?.NameServer?.Metadata.MarkMisconfigured();

                                            extendedDnsErrors.Add(new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NoReachableAuthority, ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "name server" : response.Metadata.NameServer.ToString()) + " returned lame delegation for " + question.ToString() + " at delegation " + zoneCut + "."));

                                            throw new DnsClientResponseNotPreferredException(response);
                                        }
                                    }
                                }

                                return response;
                            }, true, context, cancellationToken);
                        }
                        catch (DnsClientResponseDnssecValidationException ex)
                        {
                            if (question.ZoneCut is not null)
                            {
                                //QNAME minimization can encounter NO DATA response with unsupported NSEC3 iterations value
                                bool unsupportedNSEC3IterationsValue = false;

                                if (ex.Response is not null)
                                {
                                    extendedDnsErrors.AddRange(ex.Response.DnsClientExtendedErrors);

                                    foreach (EDnsExtendedDnsErrorOptionData eDnsOption in ex.Response.DnsClientExtendedErrors)
                                    {
                                        if (eDnsOption.InfoCode == EDnsExtendedDnsErrorCode.UnsupportedNSEC3IterationsValue)
                                        {
                                            unsupportedNSEC3IterationsValue = true;
                                            break;
                                        }
                                    }
                                }

                                if (unsupportedNSEC3IterationsValue)
                                {
                                    if (question.Name.Equals(question.MinimizedName, StringComparison.OrdinalIgnoreCase))
                                    {
                                        if (question.Type == question.MinimizedType)
                                        {
                                            //domain wont resolve
                                        }
                                        else
                                        {
                                            //disable QNAME minimization and query again to current server to get correct type response
                                            question.ZoneCut = null;
                                            nameServerIndex = currentNameServerIndex - 1;
                                            continue;
                                        }
                                    }
                                    else
                                    {
                                        //use minimized name as zone cut and query again to current server to move to next label
                                        question.ZoneCut = question.MinimizedName;
                                        nameServerIndex = currentNameServerIndex - 1;
                                        continue;
                                    }
                                }
                            }

                            //continue for loop to next name server since current name server may be out of sync
                            lastException = ex;
                            continue; //try next name server
                        }
                        catch (DnsClientResponseValidationException ex)
                        {
                            if (question.ZoneCut is not null)
                            {
                                if (question.Name.Equals(question.MinimizedName, StringComparison.OrdinalIgnoreCase))
                                {
                                    if (question.Type == question.MinimizedType)
                                    {
                                        //domain wont resolve
                                    }
                                    else
                                    {
                                        //disable QNAME minimization and query again to current server to get correct type response
                                        question.ZoneCut = null;
                                        nameServerIndex = currentNameServerIndex - 1;
                                        continue;
                                    }
                                }
                                else
                                {
                                    //use minimized name as zone cut and query again to current server to move to next label
                                    question.ZoneCut = question.MinimizedName;
                                    nameServerIndex = currentNameServerIndex - 1;
                                    continue;
                                }
                            }

                            //continue for loop to next name server since current name server may be misconfigured
                            lastException = ex;
                            continue; //try next name server
                        }
                        catch (DnsClientResolverLimitReachedException ex)
                        {
                            lastException = ex;
                            break; //resolver limit reached
                        }
                        catch (Exception ex)
                        {
                            lastException = ex;
                            continue; //try next name server
                        }

                        //add any previous extended dns errors for caching
                        if (((response.RCODE != DnsResponseCode.NoError) || (response.Answer.Count == 0)) && (extendedDnsErrors.Count > 0))
                            response.AddDnsClientExtendedErrors(extendedDnsErrors);

                        //cache response
                        cache.CacheResponse(response, false, zoneCut);

                        //set as last response
                        lastResponse = response;

                        extendedDnsErrors.AddRange(response.DnsClientExtendedErrors);

                        switch (response.RCODE)
                        {
                            case DnsResponseCode.NoError:
                                {
                                    if (response.Answer.Count > 0)
                                    {
                                        bool qnameMatches = response.Answer[0].Name.Equals(question.Name, StringComparison.OrdinalIgnoreCase);
                                        bool foundDNAME = false;

                                        if (!qnameMatches)
                                        {
                                            foreach (DnsResourceRecord answer in response.Answer)
                                            {
                                                if ((answer.Type == DnsResourceRecordType.DNAME) && question.Name.EndsWith("." + answer.Name, StringComparison.OrdinalIgnoreCase))
                                                {
                                                    foundDNAME = true;
                                                    break;
                                                }
                                            }
                                        }

                                        if (qnameMatches || foundDNAME) //checking for DNAME too
                                        {
                                            if (question.Type == question.MinimizedType)
                                            {
                                                //found answer as QNAME minimization uses A, AAAA, or DS type queries
                                            }
                                            else if (question.ZoneCut is not null)
                                            {
                                                //disable QNAME minimization and query again to current server to get correct type response
                                                question.ZoneCut = null;
                                                nameServerIndex = currentNameServerIndex - 1;
                                                continue;
                                            }
                                        }
                                        else if (question.ZoneCut is not null)
                                        {
                                            //disable QNAME minimization and query again to current server
                                            question.ZoneCut = null;
                                            nameServerIndex = currentNameServerIndex - 1;
                                            continue;
                                        }
                                        else
                                        {
                                            //continue to next name server since current name server may be misconfigured
                                            continue;
                                        }

                                        if (resolverStack.Count == 0)
                                        {
                                            TriggerNsResolution();

                                            if (extendedDnsErrors.Count > 0)
                                                response.AddDnsClientExtendedErrors(extendedDnsErrors);

                                            if (minimalResponse)
                                                return GetMinimalResponseWithoutNSAndGlue(response);

                                            return response;
                                        }
                                        else
                                        {
                                            for (int i = 0; i < response.Answer.Count; i++)
                                            {
                                                DnsResourceRecord answer = response.Answer[i];
                                                switch (answer.Type)
                                                {
                                                    case DnsResourceRecordType.AAAA:
                                                        PopStack();
                                                        nameServers[nameServerIndex] = nameServers[nameServerIndex].Clone((answer.RDATA as DnsAAAARecordData)!.Address);

                                                        //check for additional addresses and add name server entry at the end of the list to allow retrying with existing name servers in the ordered list
                                                        for (int j = i + 1; j < response.Answer.Count; j++)
                                                        {
                                                            answer = response.Answer[j];
                                                            if (answer.Type == DnsResourceRecordType.AAAA)
                                                            {
                                                                nameServers.Add(nameServers[nameServerIndex].Clone((answer.RDATA as DnsAAAARecordData)!.Address));

                                                                if (referralLimit < MAX_NS_TO_QUERY_PER_REFERRAL)
                                                                    referralLimit++; //increase to allow querying since within max referral limit
                                                            }
                                                        }

                                                        goto resolverLoop;

                                                    case DnsResourceRecordType.A:
                                                        PopStack();
                                                        nameServers[nameServerIndex] = nameServers[nameServerIndex].Clone((answer.RDATA as DnsARecordData)!.Address);

                                                        //check for additional addresses and add name server entry at the end of the list to allow retrying with existing name servers in the ordered list
                                                        for (int j = i + 1; j < response.Answer.Count; j++)
                                                        {
                                                            answer = response.Answer[j];
                                                            if (answer.Type == DnsResourceRecordType.A)
                                                            {
                                                                nameServers.Add(nameServers[nameServerIndex].Clone((answer.RDATA as DnsARecordData)!.Address));

                                                                if (referralLimit < MAX_NS_TO_QUERY_PER_REFERRAL)
                                                                    referralLimit++; //increase to allow querying since within max referral limit
                                                            }
                                                        }

                                                        goto resolverLoop;

                                                    case DnsResourceRecordType.DS:
                                                        Tuple<bool, IReadOnlyList<DnsResourceRecord>?> tupleDsRecords = await TryGetDSFromResponseAsync(response, request.Question[0].Name, context);
                                                        if (!tupleDsRecords.Item1)
                                                            throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to unable to find DS records for owner name: " + request.Question[0].Name.ToLowerInvariant(), response);

                                                        IReadOnlyList<DnsResourceRecord>? dsRecords = tupleDsRecords.Item2;

                                                        extendedDnsErrors.AddRange(response.DnsClientExtendedErrors);

                                                        PopStack();

                                                        if (dsRecords is null)
                                                        {
                                                            //zone is unsigned
                                                            //disabling DNSSEC validation
                                                            dnssecValidationState = false;
                                                            lastDSRecords = null;
                                                        }
                                                        else if (dsRecords.Count > 0)
                                                        {
                                                            lastDSRecords = dsRecords;
                                                        }

                                                        goto resolverLoop;
                                                }
                                            }

                                            //didnt find IP/DS for current name server
                                            continue; //try next name server
                                        }
                                    }
                                    else if (response.Authority.Count > 0)
                                    {
                                        DnsResourceRecord? firstAuthority = response.FindFirstAuthorityRecord();

                                        if (firstAuthority!.Type == DnsResourceRecordType.SOA)
                                        {
                                            if (dnssecValidationState && (firstAuthority.DnssecStatus == DnssecStatus.Insecure))
                                            {
                                                //found the current zone as unsigned since SOA status is insecure so disable DNSSEC validation
                                                //disabling DNSSEC validation
                                                dnssecValidationState = false;
                                                lastDSRecords = null;
                                            }

                                            if (question.ZoneCut is not null)
                                            {
                                                if (question.Name.Equals(question.MinimizedName, StringComparison.OrdinalIgnoreCase))
                                                {
                                                    if (question.Type == question.MinimizedType)
                                                    {
                                                        //record does not exists
                                                    }
                                                    else
                                                    {
                                                        //disable QNAME minimization and query again to current server to get correct type response
                                                        question.ZoneCut = null;
                                                        nameServerIndex = currentNameServerIndex - 1;
                                                        continue;
                                                    }
                                                }
                                                else
                                                {
                                                    //use minimized name as zone cut and query again to current server to move to next label
                                                    question.ZoneCut = question.MinimizedName;
                                                    nameServerIndex = currentNameServerIndex - 1;
                                                    continue;
                                                }
                                            }

                                            //NO DATA - no entry for given type
                                            if (resolverStack.Count == 0)
                                            {
                                                TriggerNsResolution();

                                                if (extendedDnsErrors.Count > 0)
                                                    response.AddDnsClientExtendedErrors(extendedDnsErrors);

                                                if (minimalResponse)
                                                    return GetMinimalResponseWithoutNSAndGlue(response);

                                                return response;
                                            }
                                            else
                                            {
                                                //NO DATA - domain does not resolve 
                                                DnsQuestionRecord lastQuestion = request.Question[0];
                                                PopStack();

                                                switch (lastQuestion.Type)
                                                {
                                                    case DnsResourceRecordType.A:
                                                    case DnsResourceRecordType.AAAA:
                                                        //didnt find IP for current name server; try next name server
                                                        nameServerIndex++; //increment to skip current name server
                                                        extendedDnsErrors.Add(new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Failed to resolve name server " + lastQuestion.Name.ToLowerInvariant() + " at delegation " + zoneCut + "."));
                                                        break;

                                                    case DnsResourceRecordType.DS:
                                                        //DS does not exists so the zone is unsigned
                                                        //disabling DNSSEC validation
                                                        dnssecValidationState = false;
                                                        lastDSRecords = null;
                                                        break;
                                                }

                                                goto resolverLoop;
                                            }
                                        }
                                        else
                                        {
                                            //check if referral response was received from the authoritative name server for the same zone cut
                                            bool continueNextNameServer = false;

                                            foreach (DnsResourceRecord authorityRecord in response.Authority)
                                            {
                                                if ((authorityRecord.Type == DnsResourceRecordType.NS) && authorityRecord.Name.Equals(zoneCut, StringComparison.OrdinalIgnoreCase))
                                                {
                                                    //referral response with authority name servers that match the zone cut
                                                    if (resolverStack.Count == 0)
                                                    {
                                                        //continue for loop to next name server since current name server may be misconfigured
                                                        continueNextNameServer = true;
                                                        break;
                                                    }
                                                    else
                                                    {
                                                        //unable to resolve current name server domain
                                                        //pop and try next name server
                                                        PopStack();
                                                        nameServerIndex++; //increment to skip current name server

                                                        goto resolverLoop;
                                                    }
                                                }
                                            }

                                            if (continueNextNameServer)
                                                break; //continue for loop to next name server since current name server may be misconfigured

                                            //check for hop limit
                                            if (hopCount >= MAX_DELEGATION_HOPS)
                                            {
                                                //max hop count reached
                                                if (resolverStack.Count == 0)
                                                {
                                                    //cannot proceed forever; return what we have and stop
                                                    if (extendedDnsErrors.Count > 0)
                                                        response.AddDnsClientExtendedErrors(extendedDnsErrors);

                                                    if (minimalResponse)
                                                        return GetMinimalResponseWithoutNSAndGlue(response);

                                                    return response;
                                                }
                                                else
                                                {
                                                    //unable to resolve current name server domain due to hop limit
                                                    //pop and try next name server
                                                    DnsQuestionRecord lastQuestion = question;
                                                    PopStack();
                                                    nameServerIndex++; //increment to skip current name server
                                                    extendedDnsErrors.Add(new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Failed to resolve name server " + lastQuestion.Name.ToLowerInvariant() + " at delegation " + zoneCut + "."));

                                                    goto resolverLoop;
                                                }
                                            }

                                            //get next hop name servers with loopback filter to prevent loops in resolution
                                            List<NameServerAddress> nextNameServers = NameServerAddress.GetNameServersFromResponse(response, ipv6Mode, true);

                                            if (nextNameServers.Count > 0)
                                            {
                                                string nextZoneCut = firstAuthority.Name;
                                                bool nextDnssecValidationState = dnssecValidationState;
                                                IReadOnlyList<DnsResourceRecord>? nextDSRecords = lastDSRecords;

                                                if (dnssecValidationState)
                                                {
                                                    Tuple<bool, IReadOnlyList<DnsResourceRecord>?> tupleDsRecords = await TryGetDSFromResponseAsync(response, nextZoneCut, context);
                                                    if (tupleDsRecords.Item1)
                                                    {
                                                        IReadOnlyList<DnsResourceRecord>? dsRecords = tupleDsRecords.Item2;

                                                        extendedDnsErrors.AddRange(response.DnsClientExtendedErrors);

                                                        //get DS records from response
                                                        if (dsRecords is null)
                                                        {
                                                            //next zone cut is validated to be unsigned
                                                            //disabling DNSSEC validation
                                                            nextDnssecValidationState = false;
                                                            nextDSRecords = null;
                                                        }
                                                        else if (dsRecords.Count > 0)
                                                        {
                                                            nextDSRecords = dsRecords;
                                                        }
                                                    }
                                                }

                                                nextNameServers = await ResolveNameServerAddressesFromCacheAsync(nextNameServers);
                                                nextNameServers.Shuffle(); //do initial shuffle to avoid querying the same first NS everytime

                                                bool prioritizeOnesWithIPAddress = asyncNsResolution || (resolverStack.Count > 0);

                                                if (question.ZoneCut is not null)
                                                    question.ZoneCut = nextZoneCut;

                                                zoneCut = nextZoneCut;
                                                dnssecValidationState = nextDnssecValidationState;
                                                lastDSRecords = nextDSRecords;
                                                nameServers = GetOrderedNameServersToPreferPerformance(nextNameServers, prioritizeOnesWithIPAddress, ipv6Mode);
                                                nameServerIndex = 0;
                                                referralLimit = Math.Min(nameServers.Count, MAX_NS_TO_QUERY_PER_REFERRAL);
                                                hopCount++;
                                                lastResponse = null; //reset last response for current zone cut

                                                //add to async NS resolution task list to improve future resolution performance and to ensure all NS records are resolved for ML selection algo to work on all of them
                                                if (asyncNsResolution)
                                                    QueueForAsyncNsResolution(nextNameServers);

                                                goto resolverLoop;
                                            }

                                            //continue for loop to next name server since current name server may be misconfigured
                                            break;
                                        }
                                    }
                                    else
                                    {
                                        //empty response: no answer, no authority
                                        if (question.ZoneCut is not null)
                                        {
                                            if (question.Name.Equals(question.MinimizedName, StringComparison.OrdinalIgnoreCase))
                                            {
                                                if (question.Type == question.MinimizedType)
                                                {
                                                    //record does not exists
                                                }
                                                else
                                                {
                                                    //disable QNAME minimization and query again to current server to get correct type response
                                                    question.ZoneCut = null;
                                                    nameServerIndex = currentNameServerIndex - 1;
                                                    continue;
                                                }
                                            }
                                            else
                                            {
                                                //use minimized name as zone cut and query again to current server to move to next label
                                                question.ZoneCut = question.MinimizedName;
                                                nameServerIndex = currentNameServerIndex - 1;
                                                continue;
                                            }
                                        }

                                        //continue for loop to next name server since current name server may be misconfigured
                                        break;
                                    }
                                }

                            case DnsResponseCode.NxDomain:
                                {
                                    if (question.ZoneCut is not null)
                                    {
                                        if (question.Name.Equals(question.MinimizedName, StringComparison.OrdinalIgnoreCase) && (question.Type == question.MinimizedType))
                                        {
                                            //domain does not exists
                                        }
                                        else
                                        {
                                            //disable QNAME minimization and query again to current server to confirm full name response
                                            question.ZoneCut = null;
                                            nameServerIndex = currentNameServerIndex - 1;
                                            continue;
                                        }
                                    }

                                    if (resolverStack.Count == 0)
                                    {
                                        TriggerNsResolution();

                                        if (extendedDnsErrors.Count > 0)
                                            response.AddDnsClientExtendedErrors(extendedDnsErrors);

                                        if (minimalResponse)
                                            return GetMinimalResponseWithoutNSAndGlue(response);

                                        return response;
                                    }
                                    else
                                    {
                                        //domain does not exists
                                        DnsQuestionRecord lastQuestion = request.Question[0];
                                        PopStack();

                                        switch (lastQuestion.Type)
                                        {
                                            case DnsResourceRecordType.A:
                                            case DnsResourceRecordType.AAAA:
                                                //current name server domain does not exists
                                                nameServerIndex++; //increment to skip current name server
                                                extendedDnsErrors.Add(new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Failed to resolve name server " + lastQuestion.Name.ToLowerInvariant() + " at delegation " + zoneCut + "."));
                                                break;

                                            case DnsResourceRecordType.DS:
                                                //DS does not exists so the zone is unsigned
                                                //disabling DNSSEC validation
                                                dnssecValidationState = false;
                                                lastDSRecords = null;
                                                break;
                                        }

                                        goto resolverLoop;
                                    }
                                }

                            default:
                                {
                                    if (question.ZoneCut is not null)
                                    {
                                        if (question.Name.Equals(question.MinimizedName, StringComparison.OrdinalIgnoreCase))
                                        {
                                            if (question.Type == question.MinimizedType)
                                            {
                                                //domain wont resolve
                                            }
                                            else
                                            {
                                                //disable QNAME minimization and query again to current server to get correct type response
                                                question.ZoneCut = null;
                                                nameServerIndex = currentNameServerIndex - 1;
                                                continue;
                                            }
                                        }
                                        else
                                        {
                                            //use minimized name as zone cut and query again to current server to move to next label
                                            question.ZoneCut = question.MinimizedName;
                                            nameServerIndex = currentNameServerIndex - 1;
                                            continue;
                                        }
                                    }

                                    //continue for loop to next name server since current name server may be misconfigured
                                    break;
                                }
                        }
                    }

                    if (context.MaxOutboundRequests < 1)
                    {
                        while (resolverStack.Count > 0)
                        {
                            PopStack();
                        }

                        //cache as failure
                        DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, [question]);

                        if (extendedDnsErrors.Count > 0)
                            failureResponse.AddDnsClientExtendedErrors(extendedDnsErrors);

                        failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.ResolverLimitReached, "Resolver limit reached (MaxOutboundRequests) for " + question.ToString() + " at delegation " + zoneCut + ".");

                        if (eDnsClientSubnet is not null)
                            failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(eDnsClientSubnet.PrefixLength, eDnsClientSubnet.PrefixLength, eDnsClientSubnet.Address));

                        cache.CacheResponse(failureResponse);

                        throw new DnsClientResolverLimitReachedException("DnsClient failed to recursively resolve the request '" + question.ToString() + "': Resolver limit reached (MaxOutboundRequests) at delegation " + zoneCut + ".", lastException);
                    }

                    //no successfull response was received from any of the name servers
                    if (resolverStack.Count == 0)
                    {
                        if (lastResponse is not null)
                        {
                            if ((lastResponse.Question.Count > 0) && lastResponse.Question[0].Equals(question))
                            {
                                if (extendedDnsErrors.Count > 0)
                                    lastResponse.AddDnsClientExtendedErrors(extendedDnsErrors);

                                if (minimalResponse)
                                    return GetMinimalResponseWithoutNSAndGlue(lastResponse);

                                return lastResponse;
                            }
                        }

                        if (lastException is null)
                        {
                            //cache as failure
                            DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, [question]);

                            if (extendedDnsErrors.Count > 0)
                                failureResponse.AddDnsClientExtendedErrors(extendedDnsErrors);

                            failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, "No valid response from name servers for " + question.ToString() + " at delegation " + zoneCut + ".");

                            if (eDnsClientSubnet is not null)
                                failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(eDnsClientSubnet.PrefixLength, eDnsClientSubnet.PrefixLength, eDnsClientSubnet.Address));

                            cache.CacheResponse(failureResponse);
                        }
                        else if (lastException is DnsClientResponseDnssecValidationException ex)
                        {
                            //cached as bad cache
                            if (extendedDnsErrors.Count > 0)
                                ex.Response.AddDnsClientExtendedErrors(extendedDnsErrors);

                            cache.CacheResponse(ex.Response, true);

                            if ((ex.Response.Question.Count == 0) || !ex.Response.Question[0].Equals(question))
                            {
                                //qname not matching due to qname minimization; cache as failure
                                DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, [question]);

                                failureResponse.AddDnsClientExtendedErrorsFrom(ex.Response);

                                if (eDnsClientSubnet is not null)
                                    failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(eDnsClientSubnet.PrefixLength, eDnsClientSubnet.PrefixLength, eDnsClientSubnet.Address));

                                cache.CacheResponse(failureResponse);
                            }

                            ExceptionDispatchInfo.Throw(lastException);
                        }
                        else if (lastException is DnsClientNoResponseException)
                        {
                            //cache as failure
                            DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, [question]);

                            if (extendedDnsErrors.Count > 0)
                                failureResponse.AddDnsClientExtendedErrors(extendedDnsErrors);

                            failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, "No valid response from name servers for " + question.ToString() + " at delegation " + zoneCut + ".");

                            if (eDnsClientSubnet is not null)
                                failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(eDnsClientSubnet.PrefixLength, eDnsClientSubnet.PrefixLength, eDnsClientSubnet.Address));

                            cache.CacheResponse(failureResponse);
                        }
                        else if (lastException is SocketException ex2)
                        {
                            //cache as failure
                            DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, [question]);

                            if (extendedDnsErrors.Count > 0)
                                failureResponse.AddDnsClientExtendedErrors(extendedDnsErrors);

                            if (ex2.SocketErrorCode == SocketError.TimedOut)
                                failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Request timed out for " + question.ToString() + " at delegation " + zoneCut + ".");
                            else
                                failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NetworkError, "Socket error for " + question.ToString() + ": " + ex2.SocketErrorCode.ToString());

                            if (eDnsClientSubnet is not null)
                                failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(eDnsClientSubnet.PrefixLength, eDnsClientSubnet.PrefixLength, eDnsClientSubnet.Address));

                            cache.CacheResponse(failureResponse);
                        }
                        else if (lastException is IOException ex3)
                        {
                            //cache as failure
                            DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, [question]);

                            if (extendedDnsErrors.Count > 0)
                                failureResponse.AddDnsClientExtendedErrors(extendedDnsErrors);

                            if (ex3.InnerException is SocketException ex3a)
                            {
                                if (ex3a.SocketErrorCode == SocketError.TimedOut)
                                    failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Request timed out for " + question.ToString() + " at delegation " + zoneCut + ".");
                                else
                                    failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NetworkError, "Socket error for " + question.ToString() + ": " + ex3a.SocketErrorCode.ToString());
                            }
                            else
                            {
                                failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NetworkError, "IO error for " + question.ToString() + ": " + ex3.Message);
                            }

                            if (eDnsClientSubnet is not null)
                                failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(eDnsClientSubnet.PrefixLength, eDnsClientSubnet.PrefixLength, eDnsClientSubnet.Address));

                            cache.CacheResponse(failureResponse);
                        }
                        else
                        {
                            //cache as failure
                            DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, [question]);

                            if (extendedDnsErrors.Count > 0)
                                failureResponse.AddDnsClientExtendedErrors(extendedDnsErrors);

                            failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.Other, "Resolver exception for " + question.ToString() + ": " + lastException.Message);

                            if (eDnsClientSubnet is not null)
                                failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(eDnsClientSubnet.PrefixLength, eDnsClientSubnet.PrefixLength, eDnsClientSubnet.Address));

                            cache.CacheResponse(failureResponse);
                        }

                        HashSet<NameServerAddress> uniqueNameServers = [.. nameServers];

                        throw new DnsClientNoResponseException("DnsClient failed to recursively resolve the request '" + question.ToString() + "': no valid response from name servers [" + uniqueNameServers.Join(maxCount: referralLimit) + "] at delegation " + zoneCut + ".", lastException);
                    }
                    else
                    {
                        DnsQuestionRecord lastQuestion = question;
                        PopStack();

                        switch (lastQuestion.Type)
                        {
                            case DnsResourceRecordType.A:
                            case DnsResourceRecordType.AAAA:
                                //current name server domain does not resolve; try next name server
                                nameServerIndex++; //increment to skip current name server
                                extendedDnsErrors.Add(new EDnsExtendedDnsErrorOptionData(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Failed to resolve name server " + lastQuestion.Name.ToLowerInvariant() + " at delegation " + zoneCut + "."));
                                break;

                            case DnsResourceRecordType.DS:
                                //DS does not resolve so cannot proceed

                                //cache as failure
                                DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, new DnsQuestionRecord[] { question });

                                if (extendedDnsErrors.Count > 0)
                                    failureResponse.AddDnsClientExtendedErrors(extendedDnsErrors);

                                failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.DnssecIndeterminate, "Attack detected! Unable to resolve DS for " + lastQuestion.Name.ToLowerInvariant());

                                if (eDnsClientSubnet is not null)
                                    failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(eDnsClientSubnet.PrefixLength, eDnsClientSubnet.PrefixLength, eDnsClientSubnet.Address));

                                cache.CacheResponse(failureResponse);

                                throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to unable to find DS records for owner name: " + lastQuestion.Name.ToLowerInvariant(), lastResponse is null ? failureResponse : lastResponse);
                        }

                        //proceed to resolver loop
                    }

                resolverLoop:;
                }

            stackLoop:;
            }
        }

        public static Task<DnsDatagram> RecursiveResolveQueryAsync(DnsQuestionRecord question, IDnsCache? cache = null, NetProxy? proxy = null, IPv6Mode ipv6Mode = IPv6Mode.Disabled, ushort udpPayloadSize = DnsDatagram.EDNS_DEFAULT_UDP_PAYLOAD_SIZE, bool randomizeName = false, bool qnameMinimization = false, bool dnssecValidation = false, NetworkAddress? eDnsClientSubnet = null, int retries = 2, int timeout = 2000, int concurrency = 2, int maxStackCount = 16, CancellationToken cancellationToken = default)
        {
            if (cache is null)
                cache = new DnsCache();

            ResolverContext context = new ResolverContext();

            return ResolveQueryAsync(question, delegate (DnsQuestionRecord q)
            {
                return RecursiveResolveAsync(q, cache, proxy, ipv6Mode, udpPayloadSize, randomizeName, qnameMinimization, dnssecValidation, eDnsClientSubnet, retries, timeout, concurrency, maxStackCount, true, context: context, cancellationToken: cancellationToken)!;
            });
        }

        public static async Task<IReadOnlyList<IPAddress>> RecursiveResolveIPAsync(string domain, IDnsCache? cache = null, NetProxy? proxy = null, IPv6Mode ipv6Mode = IPv6Mode.Disabled, ushort udpPayloadSize = DnsDatagram.EDNS_DEFAULT_UDP_PAYLOAD_SIZE, bool randomizeName = false, bool qnameMinimization = false, bool dnssecValidation = false, NetworkAddress? eDnsClientSubnet = null, int retries = 2, int timeout = 2000, int concurrency = 2, int maxStackCount = 16, CancellationToken cancellationToken = default)
        {
            if (cache is null)
                cache = new DnsCache();

            Task<DnsDatagram>? ipv6Task = ipv6Mode == IPv6Mode.Disabled ? null : RecursiveResolveQueryAsync(new DnsQuestionRecord(domain, DnsResourceRecordType.AAAA, DnsClass.IN), cache, proxy, ipv6Mode, udpPayloadSize, randomizeName, qnameMinimization, dnssecValidation, eDnsClientSubnet, retries, timeout, concurrency, maxStackCount, cancellationToken);
            Task<DnsDatagram> ipv4Task = RecursiveResolveQueryAsync(new DnsQuestionRecord(domain, DnsResourceRecordType.A, DnsClass.IN), cache, proxy, ipv6Mode, udpPayloadSize, randomizeName, qnameMinimization, dnssecValidation, eDnsClientSubnet, retries, timeout, concurrency, maxStackCount, cancellationToken);

            IReadOnlyList<IPAddress>? ipv6Addresses = ipv6Task is null ? null : ParseResponseAAAA(await ipv6Task);
            IReadOnlyList<IPAddress> ipv4Addresses = ParseResponseA(await ipv4Task);

            List<IPAddress> ipAddresses = new List<IPAddress>((ipv6Addresses is null ? 0 : ipv6Addresses.Count) + ipv4Addresses.Count);

            if (ipv6Addresses is not null)
                ipAddresses.AddRange(ipv6Addresses);

            ipAddresses.AddRange(ipv4Addresses);

            return ipAddresses;
        }

        public static async Task<IReadOnlyList<IPAddress>> ResolveIPAsync(IDnsClient dnsClient, string domain, IPv6Mode ipv6Mode = IPv6Mode.Disabled, CancellationToken cancellationToken = default)
        {
            Task<DnsDatagram>? ipv6Task = ipv6Mode == IPv6Mode.Disabled ? null : dnsClient.ResolveAsync(new DnsQuestionRecord(domain, DnsResourceRecordType.AAAA, DnsClass.IN), cancellationToken);
            Task<DnsDatagram> ipv4Task = dnsClient.ResolveAsync(new DnsQuestionRecord(domain, DnsResourceRecordType.A, DnsClass.IN), cancellationToken);

            IReadOnlyList<IPAddress>? ipv6Addresses = ipv6Task is null ? null : ParseResponseAAAA(await ipv6Task);
            IReadOnlyList<IPAddress> ipv4Addresses = ParseResponseA(await ipv4Task);

            List<IPAddress> ipAddresses = new List<IPAddress>((ipv6Addresses is null ? 0 : ipv6Addresses.Count) + ipv4Addresses.Count);

            if (ipv6Addresses is not null)
                ipAddresses.AddRange(ipv6Addresses);

            ipAddresses.AddRange(ipv4Addresses);

            return ipAddresses;
        }

        public static async Task<IReadOnlyList<string>> ResolveMXAsync(IDnsClient dnsClient, string domain, bool resolveIP = false, IPv6Mode ipv6Mode = IPv6Mode.Disabled, CancellationToken cancellationToken = default)
        {
            if (IPAddress.TryParse(domain, out _))
            {
                //host is valid ip address
                return new string[] { domain };
            }

            DnsDatagram response = await dnsClient.ResolveAsync(new DnsQuestionRecord(domain, DnsResourceRecordType.MX, DnsClass.IN), cancellationToken);
            IReadOnlyList<string> mxEntries = ParseResponseMX(response);

            if (!resolveIP)
                return mxEntries;

            //resolve IP addresses
            List<string> mxAddresses = new List<string>(ipv6Mode != IPv6Mode.Disabled ? mxEntries.Count * 2 : mxEntries.Count);

            //check glue records
            foreach (string mxEntry in mxEntries)
            {
                bool glueRecordFound = false;

                foreach (DnsResourceRecord record in response.Additional)
                {
                    switch (record.DnssecStatus)
                    {
                        case DnssecStatus.Disabled:
                        case DnssecStatus.Secure:
                        case DnssecStatus.Insecure:
                            break;

                        default:
                            continue;
                    }

                    if (record.Name.Equals(mxEntry, StringComparison.OrdinalIgnoreCase))
                    {
                        switch (record.Type)
                        {
                            case DnsResourceRecordType.A:
                                mxAddresses.Add((record.RDATA as DnsARecordData)!.Address.ToString());
                                glueRecordFound = true;
                                break;

                            case DnsResourceRecordType.AAAA:
                                if (ipv6Mode != IPv6Mode.Disabled)
                                {
                                    mxAddresses.Add((record.RDATA as DnsAAAARecordData)!.Address.ToString());
                                    glueRecordFound = true;
                                }
                                break;
                        }
                    }
                }

                if (!glueRecordFound)
                {
                    try
                    {
                        IReadOnlyList<IPAddress> ipList = await ResolveIPAsync(dnsClient, mxEntry, ipv6Mode, cancellationToken);

                        foreach (IPAddress ip in ipList)
                            mxAddresses.Add(ip.ToString());
                    }
                    catch (DnsClientException)
                    { }
                }
            }

            return mxAddresses;
        }

        public static IReadOnlyList<IPAddress> ParseResponseA(DnsDatagram response)
        {
            string domain = response.Question[0].Name;

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                    if (response.Answer.Count == 0)
                        return Array.Empty<IPAddress>();

                    List<IPAddress> ipAddresses = new List<IPAddress>(response.Answer.Count);

                    foreach (DnsResourceRecord record in response.Answer)
                    {
                        if (record.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (record.Type)
                            {
                                case DnsResourceRecordType.A:
                                    ipAddresses.Add((record.RDATA as DnsARecordData)!.Address);
                                    break;

                                case DnsResourceRecordType.CNAME:
                                    domain = (record.RDATA as DnsCNAMERecordData)!.Domain;
                                    break;
                            }
                        }
                    }

                    return ipAddresses;

                case DnsResponseCode.NxDomain:
                    throw new DnsClientNxDomainException("Domain does not exists: " + domain.ToLowerInvariant() + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : "; Name server: " + response.Metadata.NameServer.ToString()));

                default:
                    throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + response.Question[0].ToString() + "'. Received a response with RCODE: " + response.RCODE + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : " from Name server: " + response.Metadata.NameServer.ToString()), response);
            }
        }

        public static IReadOnlyList<IPAddress> ParseResponseAAAA(DnsDatagram response)
        {
            string domain = response.Question[0].Name;

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                    if (response.Answer.Count == 0)
                        return Array.Empty<IPAddress>();

                    List<IPAddress> ipAddresses = new List<IPAddress>(response.Answer.Count);

                    foreach (DnsResourceRecord record in response.Answer)
                    {
                        if (record.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (record.Type)
                            {
                                case DnsResourceRecordType.AAAA:
                                    ipAddresses.Add((record.RDATA as DnsAAAARecordData)!.Address);
                                    break;

                                case DnsResourceRecordType.CNAME:
                                    domain = (record.RDATA as DnsCNAMERecordData)!.Domain;
                                    break;
                            }
                        }
                    }

                    return ipAddresses;

                case DnsResponseCode.NxDomain:
                    throw new DnsClientNxDomainException("Domain does not exists: " + domain.ToLowerInvariant() + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : "; Name server: " + response.Metadata.NameServer.ToString()));

                default:
                    throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + response.Question[0].ToString() + "'. Received a response with RCODE: " + response.RCODE + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : " from Name server: " + response.Metadata.NameServer.ToString()), response);
            }
        }

        public static IReadOnlyList<string> ParseResponseTXT(DnsDatagram response)
        {
            string domain = response.Question[0].Name;

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                    if (response.Answer.Count == 0)
                        return Array.Empty<string>();

                    List<string> txtRecords = new List<string>(response.Answer.Count);

                    foreach (DnsResourceRecord record in response.Answer)
                    {
                        if (record.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (record.Type)
                            {
                                case DnsResourceRecordType.TXT:
                                    txtRecords.Add((record.RDATA as DnsTXTRecordData)!.GetText());
                                    break;

                                case DnsResourceRecordType.CNAME:
                                    domain = (record.RDATA as DnsCNAMERecordData)!.Domain;
                                    break;
                            }
                        }
                    }

                    return txtRecords;

                case DnsResponseCode.NxDomain:
                    throw new DnsClientNxDomainException("Domain does not exists: " + domain.ToLowerInvariant() + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : "; Name server: " + response.Metadata.NameServer.ToString()));

                default:
                    throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + response.Question[0].ToString() + "'. Received a response with RCODE: " + response.RCODE + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : " from Name server: " + response.Metadata.NameServer.ToString()), response);
            }
        }

        public static IReadOnlyList<string> ParseResponsePTR(DnsDatagram response)
        {
            string domain = response.Question[0].Name;

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                    if (response.Answer.Count == 0)
                        return Array.Empty<string>();

                    List<string> values = new List<string>(response.Answer.Count);

                    foreach (DnsResourceRecord record in response.Answer)
                    {
                        if (record.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (record.Type)
                            {
                                case DnsResourceRecordType.PTR:
                                    values.Add((record.RDATA as DnsPTRRecordData)!.Domain);
                                    break;

                                case DnsResourceRecordType.CNAME:
                                    domain = (record.RDATA as DnsCNAMERecordData)!.Domain;
                                    break;
                            }
                        }
                    }

                    return values;

                case DnsResponseCode.NxDomain:
                    throw new DnsClientNxDomainException("Domain does not exists: " + domain.ToLowerInvariant() + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : "; Name server: " + response.Metadata.NameServer.ToString()));

                default:
                    throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + response.Question[0].ToString() + "'. Received a response with RCODE: " + response.RCODE + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : " from Name server: " + response.Metadata.NameServer.ToString()), response);
            }
        }

        public static IReadOnlyList<string> ParseResponseMX(DnsDatagram response)
        {
            string domain = response.Question[0].Name;

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                    if (response.Answer.Count == 0)
                        return Array.Empty<string>();

                    List<DnsMXRecordData> mxRecords = new List<DnsMXRecordData>(response.Answer.Count);

                    foreach (DnsResourceRecord record in response.Answer)
                    {
                        if (record.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (record.Type)
                            {
                                case DnsResourceRecordType.MX:
                                    mxRecords.Add((record.RDATA as DnsMXRecordData)!);
                                    break;

                                case DnsResourceRecordType.CNAME:
                                    domain = (record.RDATA as DnsCNAMERecordData)!.Domain;
                                    break;
                            }
                        }
                    }

                    if (mxRecords.Count > 0)
                    {
                        //sort by mx preference
                        mxRecords.Sort();

                        string[] mxEntries = new string[mxRecords.Count];

                        for (int i = 0; i < mxEntries.Length; i++)
                            mxEntries[i] = mxRecords[i].Exchange;

                        return mxEntries;
                    }

                    return Array.Empty<string>();

                case DnsResponseCode.NxDomain:
                    throw new DnsClientNxDomainException("Domain does not exists: " + domain.ToLowerInvariant() + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : "; Name server: " + response.Metadata.NameServer.ToString()));

                default:
                    throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + response.Question[0].ToString() + "'. Received a response with RCODE: " + response.RCODE + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : " from Name server: " + response.Metadata.NameServer.ToString()), response);
            }
        }

        public static IReadOnlyList<DnsDSRecordData> ParseResponseDS(DnsDatagram response)
        {
            string domain = response.Question[0].Name;

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                    if (response.Answer.Count == 0)
                        return Array.Empty<DnsDSRecordData>();

                    List<DnsDSRecordData> dsRecords = new List<DnsDSRecordData>(response.Answer.Count);

                    foreach (DnsResourceRecord record in response.Answer)
                    {
                        if (record.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (record.Type)
                            {
                                case DnsResourceRecordType.DS:
                                    dsRecords.Add((record.RDATA as DnsDSRecordData)!);
                                    break;
                            }
                        }
                    }

                    return dsRecords;

                case DnsResponseCode.NxDomain:
                    throw new DnsClientNxDomainException("Domain does not exists: " + domain.ToLowerInvariant() + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : "; Name server: " + response.Metadata.NameServer.ToString()));

                default:
                    throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + response.Question[0].ToString() + "'. Received a response with RCODE: " + response.RCODE + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : " from Name server: " + response.Metadata.NameServer.ToString()), response);
            }
        }

        public static IReadOnlyList<DnsTLSARecordData>? ParseResponseTLSA(DnsDatagram response)
        {
            string domain = response.Question[0].Name;

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                    if (response.Answer.Count == 0)
                        return Array.Empty<DnsTLSARecordData>();

                    List<DnsTLSARecordData> tlsaRecords = new List<DnsTLSARecordData>(response.Answer.Count);

                    foreach (DnsResourceRecord record in response.Answer)
                    {
                        if (record.DnssecStatus != DnssecStatus.Secure)
                            continue;

                        if (record.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (record.Type)
                            {
                                case DnsResourceRecordType.TLSA:
                                    DnsTLSARecordData tlsa = (record.RDATA as DnsTLSARecordData)!;

                                    switch (tlsa.CertificateUsage)
                                    {
                                        case DnsTLSACertificateUsage.PKIX_TA:
                                        case DnsTLSACertificateUsage.PKIX_EE:
                                        case DnsTLSACertificateUsage.DANE_TA:
                                        case DnsTLSACertificateUsage.DANE_EE:
                                            break;

                                        default:
                                            continue; //unusable
                                    }

                                    switch (tlsa.Selector)
                                    {
                                        case DnsTLSASelector.Cert:
                                        case DnsTLSASelector.SPKI:
                                            break;

                                        default:
                                            continue; //unusable
                                    }

                                    switch (tlsa.MatchingType)
                                    {
                                        case DnsTLSAMatchingType.Full:
                                        case DnsTLSAMatchingType.SHA2_256:
                                        case DnsTLSAMatchingType.SHA2_512:
                                            break;

                                        default:
                                            continue; //unusable
                                    }

                                    if (tlsa.CertificateAssociationData.Length == 0)
                                        continue; //unusable

                                    tlsaRecords.Add(tlsa);
                                    break;

                                case DnsResourceRecordType.CNAME:
                                    domain = (record.RDATA as DnsCNAMERecordData)!.Domain;
                                    break;
                            }
                        }
                    }

                    return tlsaRecords;

                case DnsResponseCode.NxDomain:
                    return null;

                default:
                    throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + response.Question[0].ToString() + "'. Received a response with RCODE: " + response.RCODE + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : " from Name server: " + response.Metadata.NameServer.ToString()), response);
            }
        }

        public static IReadOnlyList<DnsZONEMDRecordData> ParseResponseZONEMD(DnsDatagram response)
        {
            string domain = response.Question[0].Name;

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                    if (response.Answer.Count == 0)
                        return [];

                    List<DnsZONEMDRecordData> zonemdRecords = new List<DnsZONEMDRecordData>(response.Answer.Count);

                    foreach (DnsResourceRecord record in response.Answer)
                    {
                        if (record.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (record.Type)
                            {
                                case DnsResourceRecordType.ZONEMD:
                                    zonemdRecords.Add((record.RDATA as DnsZONEMDRecordData)!);
                                    break;
                            }
                        }
                    }

                    return zonemdRecords;

                case DnsResponseCode.NxDomain:
                    throw new DnsClientNxDomainException("Domain does not exists: " + domain.ToLowerInvariant() + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : "; Name server: " + response.Metadata.NameServer.ToString()));

                default:
                    throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + response.Question[0].ToString() + "'. Received a response with RCODE: " + response.RCODE + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : " from Name server: " + response.Metadata.NameServer.ToString()), response);
            }
        }

        public static DnsSOARecordData? ParseResponseSOA(DnsDatagram response)
        {
            string domain = response.Question[0].Name;

            switch (response.RCODE)
            {
                case DnsResponseCode.NoError:
                    if (response.Answer.Count == 0)
                        return null;

                    foreach (DnsResourceRecord record in response.Answer)
                    {
                        if (record.Name.Equals(domain, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (record.Type)
                            {
                                case DnsResourceRecordType.SOA:
                                    return record.RDATA as DnsSOARecordData;
                            }
                        }
                    }

                    return null;

                case DnsResponseCode.NxDomain:
                    throw new DnsClientNxDomainException("Domain does not exists: " + domain.ToLowerInvariant() + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : "; Name server: " + response.Metadata.NameServer.ToString()));

                default:
                    throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + response.Question[0].ToString() + "'. Received a response with RCODE: " + response.RCODE + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : " from Name server: " + response.Metadata.NameServer.ToString()), response);
            }
        }

        public static IReadOnlyList<IPAddress> GetSystemDnsServers(IPv6Mode ipv6Mode = IPv6Mode.Disabled)
        {
            List<IPAddress> dnsAddresses = new List<IPAddress>();

            foreach (NetworkInterface nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;

                foreach (IPAddress dnsAddress in nic.GetIPProperties().DnsAddresses)
                {
                    if ((ipv6Mode == IPv6Mode.Disabled) && (dnsAddress.AddressFamily == AddressFamily.InterNetworkV6))
                        continue;

                    if ((dnsAddress.AddressFamily == AddressFamily.InterNetworkV6) && dnsAddress.IsIPv6SiteLocal)
                        continue;

                    if (!dnsAddresses.Contains(dnsAddress))
                        dnsAddresses.Add(dnsAddress);
                }
            }

            return dnsAddresses;
        }

        public static bool IsDomainNameValid(string? domain, bool throwException = false)
        {
            if (domain is null)
            {
                if (throwException)
                    throw new ArgumentNullException(nameof(domain));

                return false;
            }

            if (domain.Length == 0)
                return true; //domain is root zone

            if (domain.Length > 255)
            {
                if (throwException)
                    throw new DnsClientException("Invalid domain name [" + domain + "]: length cannot exceed 255 bytes.");

                return false;
            }

            int labelStart = 0;
            int labelEnd;
            int labelLength;
            int labelChar;
            int i;

            do
            {
                labelEnd = domain.IndexOf('.', labelStart);
                if (labelEnd < 0)
                    labelEnd = domain.Length;

                labelLength = labelEnd - labelStart;

                if (labelLength == 0)
                {
                    if (throwException)
                        throw new DnsClientException("Invalid domain name [" + domain + "]: label length cannot be 0 byte.");

                    return false;
                }

                if (labelLength > 63)
                {
                    if (throwException)
                        throw new DnsClientException("Invalid domain name [" + domain + "]: label length cannot exceed 63 bytes.");

                    return false;
                }

                if (labelLength != 1 || domain[labelStart] != '*')
                {
                    for (i = labelStart; i < labelEnd; i++)
                    {
                        labelChar = domain[i];

                        if ((labelChar >= 97) && (labelChar <= 122)) //[a-z]
                            continue;

                        if ((labelChar >= 65) && (labelChar <= 90)) //[A-Z]
                            continue;

                        if ((labelChar >= 48) && (labelChar <= 57)) //[0-9]
                            continue;

                        if (labelChar == 45) //[-]
                            continue;

                        if (labelChar == 95) //[_]
                            continue;

                        if (labelChar == 47) //[/]
                            continue;

                        if (throwException)
                            throw new DnsClientException("Invalid domain name [" + domain + "]: invalid character [" + labelChar + "] was found.");

                        return false;
                    }
                }

                labelStart = labelEnd + 1;
            }
            while (labelEnd < domain.Length);

            return true;
        }

        public static bool IsDomainNameUnicode(string domain)
        {
            foreach (char c in domain)
            {
                if (!char.IsAscii(c))
                    return true;
            }

            return false;
        }

        public static string ConvertDomainNameToAscii(string domain)
        {
            return _idnMapping.GetAscii(domain);
        }

        public static string ConvertDomainNameToUnicode(string domain)
        {
            return _idnMapping.GetUnicode(domain);
        }

        public static bool TryConvertDomainNameToUnicode(string domain, [NotNullWhen(true)] out string? idn)
        {
            if (domain.Contains("xn--", StringComparison.OrdinalIgnoreCase))
            {
                try
                {
                    idn = _idnMapping.GetUnicode(domain);
                    return true;
                }
                catch
                { }
            }

            idn = null;
            return false;
        }

        #endregion

        #region private

        private static int CompareNameServersToPreferOnesWithIPAddress(NameServerAddress x, NameServerAddress y)
        {
            if (x.IPEndPoint is null)
            {
                if (y.IPEndPoint is null)
                    return 0;
                else
                    return 1;
            }
            else
            {
                if (y.IPEndPoint is null)
                    return -1;
                else
                    return 0;
            }
        }

        private static int CompareNameServersToPreferIPv6(NameServerAddress x, NameServerAddress y)
        {
            if ((x.IPEndPoint is null) || (y.IPEndPoint is null))
                return 0;

            if ((x.IPEndPoint.AddressFamily == AddressFamily.InterNetwork) && (y.IPEndPoint.AddressFamily == AddressFamily.InterNetworkV6))
                return 1;

            if ((x.IPEndPoint.AddressFamily == AddressFamily.InterNetworkV6) && (y.IPEndPoint.AddressFamily == AddressFamily.InterNetwork))
                return -1;

            return 0;
        }

        private static int CompareNameServersToPreferIPv4(NameServerAddress x, NameServerAddress y)
        {
            if ((x.IPEndPoint is null) || (y.IPEndPoint is null))
                return 0;

            if ((x.IPEndPoint.AddressFamily == AddressFamily.InterNetworkV6) && (y.IPEndPoint.AddressFamily == AddressFamily.InterNetwork))
                return 1;

            if ((x.IPEndPoint.AddressFamily == AddressFamily.InterNetwork) && (y.IPEndPoint.AddressFamily == AddressFamily.InterNetworkV6))
                return -1;

            return 0;
        }

        private static int CompareNameServersToPreferPerformance(NameServerAddress x, NameServerAddress y)
        {
            double v1 = x.Metadata.GetNetRTT();
            double v2 = y.Metadata.GetNetRTT();

            return v1.CompareTo(v2);
        }

        public static void SortNameServersToPreferIPv6(List<NameServerAddress> nameServers)
        {
            //sort name servers to prefer IPv6
            nameServers.Sort(CompareNameServersToPreferIPv6);

            int referralLimit = Math.Min(nameServers.Count, MAX_NS_TO_QUERY_PER_REFERRAL);
            if (nameServers.Count > referralLimit)
            {
                //ensure the second half of the referral limit is IPv4 name servers
                int referralLimitForIpv6 = Convert.ToInt32(Math.Ceiling(referralLimit / 2.0));

                //sort name servers above ipv6 referral limit to prefer IPv4
                nameServers.Sort(referralLimitForIpv6, nameServers.Count - referralLimitForIpv6, _compareNameServersToPreferIPv4Comparer);

                //sort name servers above referral limit to again prefer ipv6
                nameServers.Sort(referralLimit, nameServers.Count - referralLimit, _compareNameServersToPreferIPv6Comparer);
            }
        }

        private static List<NameServerAddress> GetOrderedNameServersToPreferPerformance(IReadOnlyCollection<NameServerAddress> nameServers, bool prioritizeOnesWithIPAddress, IPv6Mode ipv6Mode)
        {
            List<NameServerAddress> nameServersList = [.. nameServers];

            //Using Epsilon-Greedy Algorithm
            const int EPSILON = 5;
            int p = RandomNumberGenerator.GetInt32(100);

            nameServersList.Shuffle(); //always shuffle first to ensure randomness before sorting; covers exploration part of epsilon-greedy algorithm

            if (p >= EPSILON)
                nameServersList.Sort(CompareNameServersToPreferPerformance); //exploitation                

            if (prioritizeOnesWithIPAddress)
                nameServersList.Sort(CompareNameServersToPreferOnesWithIPAddress); //sort name servers to prioritize ones with IP address

            if (ipv6Mode == IPv6Mode.Preferred)
                SortNameServersToPreferIPv6(nameServersList);

            return nameServersList;
        }

        private static async Task<List<NameServerAddress>> GetRootServersUsingRootHintsAsync(IDnsCache cache, NetProxy? proxy, IPv6Mode ipv6Mode, ushort udpPayloadSize, bool dnssecValidation, int retries, int timeout, int concurrency, CancellationToken cancellationToken = default)
        {
            //create copy of root name servers array so that the values in original array are not messed due to shuffling feature
            IReadOnlyList<NameServerAddress> rootHints;

            switch (ipv6Mode)
            {
                case IPv6Mode.Enabled:
                    {
                        List<NameServerAddress> ipv4Hints = [.. IPv4_ROOT_HINTS];
                        List<NameServerAddress> ipv6Hints = [.. IPv6_ROOT_HINTS];

                        ipv4Hints.Shuffle();
                        ipv6Hints.Shuffle();

                        rootHints = ipv6Hints.Interleave(ipv4Hints); //interleave name servers
                    }
                    break;

                case IPv6Mode.Preferred:
                    {
                        List<NameServerAddress> nameServersList = [.. IPv6_ROOT_HINTS, .. IPv4_ROOT_HINTS];
                        nameServersList.Shuffle();
                        nameServersList.Sort(CompareNameServersToPreferIPv6); //sort name servers to prefer IPv6

                        rootHints = nameServersList;
                    }
                    break;

                default:
                    {
                        List<NameServerAddress> ipv4Hints = [.. IPv4_ROOT_HINTS];
                        ipv4Hints.Shuffle();

                        rootHints = ipv4Hints;
                    }
                    break;
            }

            //get root servers by priming query
            DnsClient dnsClient = new DnsClient(rootHints);

            dnsClient._cache = cache;
            dnsClient._proxy = proxy;
            dnsClient._ipv6Mode = ipv6Mode;
            dnsClient._udpPayloadSize = udpPayloadSize;
            dnsClient._dnssecValidation = dnssecValidation;
            dnsClient._retries = retries;
            dnsClient._timeout = timeout;
            dnsClient._concurrency = concurrency;

            DnsQuestionRecord question = new DnsQuestionRecord("", DnsResourceRecordType.NS, DnsClass.IN);
            DnsDatagram response;

            if (dnssecValidation)
                response = await dnsClient.InternalDnssecResolveAsync(question, cancellationToken);
            else
                response = await dnsClient.InternalNoDnssecResolveAsync(new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [question], udpPayloadSize: udpPayloadSize), cancellationToken);

            //validate priming query response
            if (response.RCODE != DnsResponseCode.NoError)
                throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + question.ToString() + "'. Received a response with RCODE: " + response.RCODE + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "" : " from Name server: " + response.Metadata.NameServer.ToString()), response);

            if ((response.Answer.Count == 0) || (response.Authority.Count > 0) || (response.Additional.Count == 0))
                throw new DnsClientFailureResponseException("DnsClient failed to resolve the request '" + question.ToString() + "'. Received a response without any answer" + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "." : " from Name server: " + response.Metadata?.NameServer?.ToString()), response);

            cache.CacheResponse(response);

            List<NameServerAddress> rootServers = NameServerAddress.GetNameServersFromResponse(response, ipv6Mode, true);
            rootServers.Shuffle();

            if (ipv6Mode == IPv6Mode.Preferred)
                SortNameServersToPreferIPv6(rootServers);

            return rootServers;
        }

        private static async Task DnssecValidateResponseAsync(DnsDatagram response, IReadOnlyList<DnsResourceRecord> lastDSRecords, DnsClient dnsClient, IDnsCache cache, ushort udpPayloadSize, ResolverContext? context = null, CancellationToken cancellationToken = default)
        {
            Dictionary<string, bool> mldsaRequirements = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);

            //find current DNSKEY
            IReadOnlyList<DnsResourceRecord> currentDnsKeyRecords = await GetDnsKeyForAsync(lastDSRecords, dnsClient, cache, udpPayloadSize, mldsaRequirements, context, cancellationToken);

            string lastDSOwnerName = lastDSRecords[0].Name;
            DnsClass @class = response.Question[0].Class;
            List<DnsResourceRecord> allDnsKeyRecords = new List<DnsResourceRecord>(4);
            List<string>? unsignedZones = null;

            //add current dns key
            allDnsKeyRecords.AddRange(currentDnsKeyRecords);

            //Authenticate applicable configured ML-DSA anchors independently of RRSIG signer names.
            Dictionary<string, IReadOnlyList<DnsResourceRecord>>? anchorKeys = dnsClient.GetApplicableMldsaTrustAnchors(response);
            if (anchorKeys is not null)
            {
                foreach (string zone in new List<string>(anchorKeys.Keys))
                {
                    IReadOnlyList<DnsResourceRecord> keys;
                    if (zone.Equals(lastDSOwnerName, StringComparison.OrdinalIgnoreCase))
                    {
                        keys = currentDnsKeyRecords;
                    }
                    else
                    {
                        keys = await GetDnsKeyForAsync(anchorKeys[zone], dnsClient, cache, udpPayloadSize, mldsaRequirements, context, cancellationToken);
                        allDnsKeyRecords.AddRange(keys);
                    }

                    anchorKeys[zone] = keys;
                }
            }

            //find signer's names for verification
            IReadOnlyCollection<string> signersNames = FindSignersNames(response, mldsaRequirements);

            //find DNSKEYs for all signers that are sub domain names for last DS record owner name
            foreach (string signersName in signersNames)
            {
                if (signersName.Equals(lastDSOwnerName, StringComparison.OrdinalIgnoreCase) || (anchorKeys is not null && anchorKeys.ContainsKey(signersName)))
                    continue; //already authenticated these DNSKEYs

                IReadOnlyList<DnsResourceRecord>? dnsKeyRecords;
                string? closestAnchor = null;
                if (anchorKeys is not null)
                {
                    foreach (string zone in anchorKeys.Keys)
                    {
                        if (IsWithinZone(signersName, zone) && ((closestAnchor is null) || (zone.Length > closestAnchor.Length)))
                            closestAnchor = zone;
                    }
                }

                if (closestAnchor is not null)
                {
                    dnsKeyRecords = await FindDnsKeyForAsync(signersName, @class, anchorKeys![closestAnchor], dnsClient, cache, udpPayloadSize, response, mldsaRequirements, context, cancellationToken);
                }
                else if (signersName.EndsWith("." + lastDSOwnerName, StringComparison.OrdinalIgnoreCase) || (lastDSOwnerName.Length == 0))
                {
                    //signer's name is a subdomain for last DS record owner name
                    //find signer's DNSKEYs
                    dnsKeyRecords = await FindDnsKeyForAsync(signersName, @class, currentDnsKeyRecords, dnsClient, cache, udpPayloadSize, response, mldsaRequirements, context, cancellationToken);
                }
                else
                {
                    //When a strict configured anchor selected the starting zone, retain other applicable anchors.
                    IReadOnlyList<DnsResourceRecord> signerAnchor = ROOT_TRUST_ANCHORS;
                    if (anchorKeys is not null)
                    {
                        string? domain = signersName;
                        while (domain is not null)
                        {
                            if (dnsClient._trustAnchors is not null && dnsClient._trustAnchors.TryGetValue(domain, out IReadOnlyList<DnsResourceRecord>? configured))
                            {
                                signerAnchor = configured;
                                break;
                            }

                            domain = DnsCache.GetParentZone(domain, true);
                        }
                    }

                    IReadOnlyList<DnsResourceRecord> signerAnchorKeys = await GetDnsKeyForAsync(signerAnchor, dnsClient, cache, udpPayloadSize, mldsaRequirements, context, cancellationToken);

                    if (signersName.Equals(signerAnchor[0].Name, StringComparison.OrdinalIgnoreCase))
                        dnsKeyRecords = signerAnchorKeys;
                    else
                        dnsKeyRecords = await FindDnsKeyForAsync(signersName, @class, signerAnchorKeys, dnsClient, cache, udpPayloadSize, response, mldsaRequirements, context, cancellationToken);
                }

                if (dnsKeyRecords is null)
                {
                    if (unsignedZones is null)
                        unsignedZones = new List<string>(2);

                    unsignedZones.Add(signersName);
                }
                else
                {
                    allDnsKeyRecords.AddRange(dnsKeyRecords);
                }
            }

            try
            {
                //verify signature for all records in response
                await DnssecValidateSignatureAsync(response, allDnsKeyRecords, unsignedZones, mldsaRequirements, context);

                //validate proofs for response
                switch (response.RCODE)
                {
                    case DnsResponseCode.NoError:
                        if (response.Answer.Count > 0)
                        {
                            foreach (DnsResourceRecord rrsigRecord in response.Answer)
                            {
                                if (rrsigRecord.Type != DnsResourceRecordType.RRSIG)
                                    continue;

                                DnsRRSIGRecordData rrsig = (rrsigRecord.RDATA as DnsRRSIGRecordData)!;

                                //A rejected signature may name an unauthenticated signer below a known zone.
                                //Use the nearest known policy only for excluding proof obligations, not for authenticating signatures.
                                if ((rrsigRecord.DnssecStatus != DnssecStatus.Secure) &&
                                    (IsMldsaRequiredForName(rrsig.SignersName, mldsaRequirements) || CrossesKnownMldsaBoundary(rrsigRecord, rrsig.SignersName, mldsaRequirements)))
                                    continue;

                                if (DnsRRSIGRecordData.IsWildcard(rrsigRecord, out string? nextCloserName))
                                {
                                    //For every wildcard expansion, we need to prove that the expansion was allowed.

                                    //validate wildcard
                                    DnsResourceRecordType typeCovered = rrsig.TypeCovered;
                                    DnsClass? strictWildcardClass = mldsaRequirements.TryGetValue(rrsig.SignersName, out bool requireMldsa) && requireMldsa ? rrsigRecord.Class : null;
                                    DnssecProofOfNonExistence proofOfNonExistence = await GetValidatedProofOfNonExistenceAsync(response, rrsigRecord.Name, typeCovered, context, true, nextCloserName, rrsig.SignersName, strictWildcardClass);
                                    switch (proofOfNonExistence)
                                    {
                                        case DnssecProofOfNonExistence.OptOut:
                                        case DnssecProofOfNonExistence.NxDomain:
                                        case DnssecProofOfNonExistence.UnsupportedNSEC3IterationsValue:
                                            //record does not exists so wildcard is valid
                                            break;

                                        case DnssecProofOfNonExistence.TooManyNsec3HashOperations:
                                            response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.TooManyCryptoValidations, "Attack detected! Too many NSEC3 hash operations for " + rrsigRecord.Name.ToLowerInvariant() + ". " + typeCovered.ToString() + " " + rrsigRecord.Class.ToString());
                                            throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to too many NSEC3 hash operations for owner name: " + rrsigRecord.Name.ToLowerInvariant() + ". " + typeCovered.ToString() + " " + rrsigRecord.Class.ToString(), response);

                                        default:
                                            response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NSECMissing, "Attack detected! Missing non-existence proof (Wildcard) for " + rrsigRecord.Name.ToLowerInvariant() + ". " + typeCovered.ToString() + " " + rrsigRecord.Class.ToString());
                                            throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed as the response was unable to prove non-existence (Wildcard) for owner name: " + rrsigRecord.Name.ToLowerInvariant() + ". " + typeCovered.ToString() + " " + rrsigRecord.Class.ToString(), response);
                                    }
                                }
                            }
                        }

                        //check authority even if answer section is not empty due to CNAME cases
                        if (response.Authority.Count > 0)
                        {
                            DnsQuestionRecord question = response.Question[0];
                            DnsResourceRecord? firstAuthority = response.FindFirstAuthorityRecord();

                            switch (firstAuthority!.Type)
                            {
                                case DnsResourceRecordType.SOA:
                                    {
                                        //NO DATA
                                        string qname = question.Name.ToLowerInvariant();

                                        if (response.Answer.Count > 0)
                                        {
                                            DnsResourceRecord? lastRR = response.GetLastAnswerRecord();
                                            if ((lastRR is not null) && (lastRR.Type == DnsResourceRecordType.CNAME))
                                                qname = (lastRR.RDATA as DnsCNAMERecordData)!.Domain.ToLowerInvariant();
                                        }

                                        if (IsDomainUnsigned(qname, unsignedZones, mldsaRequirements))
                                            break;

                                        DnssecProofOfNonExistence proofOfNonExistence = await GetValidatedProofOfNonExistenceAsync(response, qname, question.Type, context);
                                        switch (proofOfNonExistence)
                                        {
                                            case DnssecProofOfNonExistence.OptOut:
                                            case DnssecProofOfNonExistence.NoData:
                                            case DnssecProofOfNonExistence.InsecureDelegation: //proves no DS record exists
                                            case DnssecProofOfNonExistence.UnsupportedNSEC3IterationsValue:
                                                //no data for the type was found
                                                break;

                                            case DnssecProofOfNonExistence.TooManyNsec3HashOperations:
                                                response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.TooManyCryptoValidations, "Attack detected! Too many NSEC3 hash operations for " + qname + ". " + question.Type.ToString() + " " + question.Class.ToString());
                                                throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to too many NSEC3 hash operations for owner name: " + qname + ". " + question.Type.ToString() + " " + question.Class.ToString(), response);

                                            default:
                                                response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NSECMissing, "Attack detected! Missing non-existence proof (No Data) for " + qname + ". " + question.Type.ToString() + " " + question.Class.ToString());
                                                throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed as the response was unable to prove non-existence (No Data) for owner name: " + qname + ". " + question.Type.ToString() + " " + question.Class.ToString(), response);
                                        }
                                    }
                                    break;

                                case DnsResourceRecordType.NS:
                                    {
                                        //validate if DS records are really missing
                                        DnssecProofOfNonExistence proofOfNonExistence = await GetValidatedProofOfNonExistenceAsync(response, question.Name, DnsResourceRecordType.DS, context);
                                        switch (proofOfNonExistence)
                                        {
                                            case DnssecProofOfNonExistence.InsecureDelegation:
                                            case DnssecProofOfNonExistence.OptOut:
                                            case DnssecProofOfNonExistence.NoData:
                                            case DnssecProofOfNonExistence.UnsupportedNSEC3IterationsValue:
                                                //proved that DS is missing and the zone is unsigned
                                                //mark NS records as Insecure as a signal to identify the unsigned zone cut
                                                foreach (DnsResourceRecord record in response.Authority)
                                                {
                                                    if (record.Type == DnsResourceRecordType.NS)
                                                        record.SetDnssecStatus(DnssecStatus.Insecure, true);
                                                }

                                                break;
                                        }
                                    }
                                    break;

                                default:
                                    if (response.Answer.Count == 0)
                                    {
                                        response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NSECMissing, "Attack detected! Missing non-existence proof (No Data) for " + question.ToString());
                                        throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed as the response was unable to prove non-existence (No Data) for owner name: " + question.ToString(), response);
                                    }

                                    break;
                            }
                        }
                        else if (response.Answer.Count == 0)
                        {
                            //empty answer and authority section
                            DnsQuestionRecord question = response.Question[0];

                            if (IsDomainUnsigned(question.Name, unsignedZones, mldsaRequirements))
                                break;

                            response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NSECMissing, "Attack detected! Missing non-existence proof (No Data) for " + question.ToString());
                            throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed as the response was unable to prove non-existence (No Data) for owner name: " + question.ToString(), response);
                        }

                        break;

                    case DnsResponseCode.NxDomain:
                        {
                            DnsQuestionRecord question = response.Question[0];
                            string qname = question.Name.ToLowerInvariant();

                            if (response.Answer.Count > 0)
                            {
                                DnsResourceRecord? lastRR = response.GetLastAnswerRecord();
                                if ((lastRR is not null) && (lastRR.Type == DnsResourceRecordType.CNAME))
                                    qname = (lastRR.RDATA as DnsCNAMERecordData)!.Domain.ToLowerInvariant();
                            }

                            if (IsDomainUnsigned(qname, unsignedZones, mldsaRequirements))
                                break;

                            DnssecProofOfNonExistence proofOfNonExistence = await GetValidatedProofOfNonExistenceAsync(response, qname, question.Type, context);
                            switch (proofOfNonExistence)
                            {
                                case DnssecProofOfNonExistence.OptOut:
                                case DnssecProofOfNonExistence.NxDomain:
                                case DnssecProofOfNonExistence.UnsupportedNSEC3IterationsValue:
                                    //domain does not exists or could not prove it exists due to opt-opt
                                    break;

                                case DnssecProofOfNonExistence.TooManyNsec3HashOperations:
                                    response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.TooManyCryptoValidations, "Attack detected! Too many NSEC3 hash operations for " + qname + ". " + question.Type.ToString() + " " + question.Class.ToString());
                                    throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to too many NSEC3 hash operations for owner name: " + qname + ". " + question.Type.ToString() + " " + question.Class.ToString(), response);

                                default:
                                    response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NSECMissing, "Attack detected! Missing non-existence proof (NX Domain) for " + qname + ". " + question.Type.ToString() + " " + question.Class.ToString());
                                    throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed as the response was unable to prove non-existence (NX Domain) for owner name: " + qname + ". " + question.Type.ToString() + " " + question.Class.ToString(), response);
                            }
                        }
                        break;
                }
            }
            catch (DnsClientResponseDnssecValidationException ex)
            {
                cache.CacheResponse(ex.Response, true);
                throw;
            }
        }

        private static async Task DnssecValidateSignatureAsync(DnsDatagram response, IReadOnlyList<DnsResourceRecord> dnsKeyRecords, IReadOnlyList<string>? unsignedZones, Dictionary<string, bool> mldsaRequirements, ResolverContext? context = null)
        {
            //check if any DNSKEY with a supported algorithm is available
            if (!DnsDNSKEYRecordData.IsAnyDnssecAlgorithmSupported(dnsKeyRecords))
            {
                //no DNSKEY available with a supported algorithm; mark response as Insecure
                response.SetDnssecStatusForAllRecords(DnssecStatus.Insecure);
                return;
            }

            //check if DNSKEYs are marked as insecure
            foreach (DnsResourceRecord dnsKeyRecord in dnsKeyRecords)
            {
                if (dnsKeyRecord.Type != DnsResourceRecordType.DNSKEY)
                    continue;

                if (dnsKeyRecord.DnssecStatus == DnssecStatus.Insecure)
                {
                    //DNSKEY with insecure status found; mark response as Insecure
                    response.SetDnssecStatusForAllRecords(DnssecStatus.Insecure);
                    return;
                }
            }

            //verify signature for all records in response

            if (response.Answer.Count > 0)
            {
                await DnssecValidateSignatureAsync(response, response.Answer, dnsKeyRecords, unsignedZones, false, false, mldsaRequirements, context);

                if (response.Question[0].Type == DnsResourceRecordType.DNSKEY)
                    dnsKeyRecords = response.Answer; //use all DNSKEYs for validating authority & additional sections
            }

            if (response.Authority.Count > 0)
                await DnssecValidateSignatureAsync(response, response.Authority, dnsKeyRecords, unsignedZones, true, false, mldsaRequirements, context);

            if (response.Additional.Count > 1) //OPT record always exists
                await DnssecValidateSignatureAsync(response, response.Additional, dnsKeyRecords, unsignedZones, false, true, mldsaRequirements, context);

            //update all record status
            response.SetDnssecStatusForAllRecords(DnssecStatus.Indeterminate);
        }

        private static async Task DnssecValidateSignatureAsync(DnsDatagram response, IReadOnlyList<DnsResourceRecord> records, IReadOnlyList<DnsResourceRecord> dnsKeyRecords, IReadOnlyList<string>? unsignedZones, bool isAuthoritySection, bool isAdditionalSection, Dictionary<string, bool> mldsaRequirements, ResolverContext? context = null)
        {
            Dictionary<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> groupedRecords = DnsResourceRecord.GroupRecords(records, true);

            foreach (KeyValuePair<string, Dictionary<DnsResourceRecordType, List<DnsResourceRecord>>> groupedRecord in groupedRecords)
            {
                string ownerName = groupedRecord.Key;
                Dictionary<DnsResourceRecordType, List<DnsResourceRecord>> rrsets = groupedRecord.Value;

                if (IsDomainUnsigned(ownerName, unsignedZones, mldsaRequirements))
                {
                    foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrset in rrsets)
                        foreach (DnsResourceRecord record in rrset.Value)
                            record.SetDnssecStatus(DnssecStatus.Insecure);

                    continue;
                }

                foreach (KeyValuePair<DnsResourceRecordType, List<DnsResourceRecord>> rrset in rrsets)
                {
                    DnsResourceRecordType rrsetType = rrset.Key;

                    switch (rrsetType)
                    {
                        case DnsResourceRecordType.RRSIG:
                            continue;

                        case DnsResourceRecordType.OPT:
                            foreach (DnsResourceRecord record in rrset.Value)
                                record.SetDnssecStatus(DnssecStatus.Indeterminate);

                            continue;
                    }

                    if (isAuthoritySection && (response.Answer.Count == 0) && (rrsetType == DnsResourceRecordType.NS))
                    {
                        //referrer NS records are never signed

                        foreach (DnsResourceRecord record in rrset.Value)
                            record.SetDnssecStatus(DnssecStatus.Indeterminate);

                        continue;
                    }

                    DnsClass rrsetClass = rrset.Value[0].Class;
                    bool foundValidSignature = false;
                    EDnsExtendedDnsErrorCode lastExtendedDnsErrorCode = EDnsExtendedDnsErrorCode.RRSIGsMissing;

                    //find RRSIG for current RRSET
                    foreach (DnsResourceRecord rrsigRecord in records)
                    {
                        if (rrsigRecord.Type != DnsResourceRecordType.RRSIG)
                            continue;

                        //The RRSIG RR and the RRset MUST have the same owner name and the same class.
                        if (rrsigRecord.Name.Equals(ownerName, StringComparison.OrdinalIgnoreCase) && (rrsigRecord.Class == rrsetClass))
                        {
                            DnsRRSIGRecordData rrsig = (rrsigRecord.RDATA as DnsRRSIGRecordData)!;

                            //The RRSIG RR's Signer's Name field MUST be the name of the zone that contains the RRset.
                            if ((rrsig.SignersName.Length > 0) && !ownerName.Equals(rrsig.SignersName, StringComparison.OrdinalIgnoreCase) && !ownerName.EndsWith("." + rrsig.SignersName, StringComparison.OrdinalIgnoreCase))
                                continue;

                            if (rrsig.Labels < DnsRRSIGRecordData.GetLabelCount(rrsig.SignersName))
                                continue; //RRSIG RR's Signer's Name field is not the name of the zone that contains the RRset due to Label being less than the ones in Signer's name

                            //The RRSIG RR's Type Covered field MUST equal the RRset's type.
                            if (rrsig.TypeCovered != rrsetType)
                                continue;

                            //Apply the policy of the authenticated signing zone, not the RRset owner.
                            if (!mldsaRequirements.TryGetValue(rrsig.SignersName, out bool requireMldsa) || (requireMldsa && (rrsig.Algorithm != DnssecAlgorithm.MLDSA44)))
                                continue;

                            if (CrossesKnownMldsaBoundary(rrset.Value[0], rrsig.SignersName, mldsaRequirements))
                                continue;

                            //KeyTrap mitigation
                            if (context is not null)
                            {
                                if (context.MaxCryptoValidations < 1)
                                {
                                    if (context.MaxCryptoSuspensions <= 1)
                                    {
                                        lastExtendedDnsErrorCode = EDnsExtendedDnsErrorCode.TooManyCryptoValidations;
                                        break; //resolver limit reached
                                    }

                                    context.DecrementMaxCryptoSuspensions();

                                    //suspend current task by yielding
                                    await Task.Yield();

                                    context.ResetMaxCryptoValidations();
                                }

                                context.DecrementMaxCryptoValidations();
                            }

                            //validate records
                            if (rrsig.IsSignatureValid(rrset.Value, dnsKeyRecords, out EDnsExtendedDnsErrorCode extendedDnsErrorCode, context))
                            {
                                foundValidSignature = true;

                                rrsigRecord.SetDnssecStatus(DnssecStatus.Secure);
                            }
                            else
                            {
                                lastExtendedDnsErrorCode = extendedDnsErrorCode;

                                switch (extendedDnsErrorCode)
                                {
                                    case EDnsExtendedDnsErrorCode.DnssecBogus:
                                    case EDnsExtendedDnsErrorCode.SignatureExpired:
                                    case EDnsExtendedDnsErrorCode.SignatureNotYetValid:
                                    case EDnsExtendedDnsErrorCode.RRSIGsMissing: //the RRSIG RR did not pass the necessary validation checks and MUST NOT be used to authenticate this RRset.
                                    case EDnsExtendedDnsErrorCode.NoZoneKeyBitSet:
                                    case EDnsExtendedDnsErrorCode.DNSKEYMissing:
                                    case EDnsExtendedDnsErrorCode.TooManyCryptoValidations:
                                        rrsigRecord.SetDnssecStatus(DnssecStatus.Bogus);
                                        break;

                                    case EDnsExtendedDnsErrorCode.UnsupportedDnsKeyAlgorithm:
                                        rrsigRecord.SetDnssecStatus(DnssecStatus.Insecure);
                                        break;

                                    default:
                                        rrsigRecord.SetDnssecStatus(DnssecStatus.Indeterminate);
                                        break;
                                }

                                if (extendedDnsErrorCode == EDnsExtendedDnsErrorCode.TooManyCryptoValidations)
                                    break; //resolver limit reached
                            }
                        }
                    }

                    if (foundValidSignature)
                    {
                        foreach (DnsResourceRecord record in rrset.Value)
                            record.SetDnssecStatus(DnssecStatus.Secure);
                    }
                    else if (isAuthoritySection && (rrsetType == DnsResourceRecordType.NS) && (lastExtendedDnsErrorCode == EDnsExtendedDnsErrorCode.RRSIGsMissing))
                    {
                        //non referrer response with NS records in authority section and missing RRSIG
                        foreach (DnsResourceRecord record in rrset.Value)
                            record.SetDnssecStatus(DnssecStatus.Indeterminate);
                    }
                    else
                    {
                        switch (lastExtendedDnsErrorCode)
                        {
                            case EDnsExtendedDnsErrorCode.DnssecBogus:
                            case EDnsExtendedDnsErrorCode.SignatureExpired:
                            case EDnsExtendedDnsErrorCode.SignatureNotYetValid:
                                //RRSIG with invalid signature
                                foreach (DnsResourceRecord record in rrset.Value)
                                    record.SetDnssecStatus(DnssecStatus.Bogus);

                                response.AddDnsClientExtendedError(lastExtendedDnsErrorCode, "Attack detected! " + ownerName.ToLowerInvariant() + " " + rrsetType + " " + rrsetClass.ToString());

                                if (!isAdditionalSection)
                                    throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to invalid signature [" + lastExtendedDnsErrorCode.ToString() + "] for owner name: " + ownerName.ToLowerInvariant() + ". " + rrsetType + " " + rrsetClass, response);

                                break;

                            case EDnsExtendedDnsErrorCode.UnsupportedDnsKeyAlgorithm:
                                //Missing RRSIG with a supported algorithm
                                foreach (DnsResourceRecord record in rrset.Value)
                                    record.SetDnssecStatus(DnssecStatus.Bogus);

                                response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.RRSIGsMissing, "Attack detected! Missing RRSIG with a supported algorithm for " + ownerName.ToLowerInvariant() + " " + rrsetType + " " + rrsetClass.ToString());

                                if (!isAdditionalSection)
                                    throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due missing RRSIG with a supported algorithm for owner name: " + ownerName.ToLowerInvariant() + ". " + rrsetType + " " + rrsetClass, response);

                                break;

                            case EDnsExtendedDnsErrorCode.RRSIGsMissing:
                                //missing RRSIG for the RRSet

                                if (rrsetType == DnsResourceRecordType.CNAME)
                                {
                                    //check if CNAME was synthesized from DNAME
                                    bool foundDNAME = false;
                                    DnsResourceRecord cnameRecord = rrset.Value[0];

                                    foreach (DnsResourceRecord dnameRecord in records)
                                    {
                                        if (dnameRecord.Type != DnsResourceRecordType.DNAME)
                                            continue;

                                        if (cnameRecord.Name.EndsWith("." + dnameRecord.Name, StringComparison.OrdinalIgnoreCase))
                                        {
                                            string synthesizedCNAME = (dnameRecord.RDATA as DnsDNAMERecordData)!.Substitute(cnameRecord.Name, dnameRecord.Name);
                                            string CNAME = (cnameRecord.RDATA as DnsCNAMERecordData)!.Domain;

                                            if (synthesizedCNAME.Equals(CNAME, StringComparison.OrdinalIgnoreCase))
                                            {
                                                //found CNAME synthesized from DNAME
                                                cnameRecord.SetDnssecStatus(DnssecStatus.Secure);

                                                foundDNAME = true;
                                                break;
                                            }
                                        }
                                    }

                                    if (foundDNAME)
                                        continue; //continue to next rrset
                                }

                                if (isAdditionalSection)
                                {
                                    foreach (DnsResourceRecord record in rrset.Value)
                                        record.SetDnssecStatus(DnssecStatus.Indeterminate);
                                }
                                else
                                {
                                    foreach (DnsResourceRecord record in rrset.Value)
                                        record.SetDnssecStatus(DnssecStatus.Bogus);

                                    response.AddDnsClientExtendedError(lastExtendedDnsErrorCode, "Attack detected! " + ownerName.ToLowerInvariant() + ". " + rrsetType + " " + rrsetClass);

                                    throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to missing RRSIG for owner name: " + ownerName.ToLowerInvariant() + ". " + rrsetType + " " + rrsetClass, response);
                                }

                                break;

                            default:
                                foreach (DnsResourceRecord record in rrset.Value)
                                    record.SetDnssecStatus(DnssecStatus.Bogus);

                                response.AddDnsClientExtendedError(lastExtendedDnsErrorCode, "Attack detected! " + ownerName.ToLowerInvariant() + ". " + rrsetType + " " + rrsetClass);

                                if (!isAdditionalSection)
                                    throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to reason: " + lastExtendedDnsErrorCode.ToString() + ", for owner name: " + ownerName.ToLowerInvariant() + ". " + rrsetType + " " + rrsetClass, response);

                                break;
                        }
                    }
                }
            }
        }

        private static async Task<IReadOnlyList<DnsResourceRecord>?> FindDnsKeyForAsync(string ownerName, DnsClass @class, IReadOnlyList<DnsResourceRecord> currentDnsKeyRecords, DnsClient dnsClient, IDnsCache cache, ushort udpPayloadSize, DnsDatagram originalResponse, Dictionary<string, bool> mldsaRequirements, ResolverContext? context = null, CancellationToken cancellationToken = default)
        {
            string dnsKeyOwnerName = currentDnsKeyRecords[0].Name;

            if (ownerName.Equals(dnsKeyOwnerName, StringComparison.OrdinalIgnoreCase) || ((dnsKeyOwnerName.Length > 0) && !ownerName.EndsWith("." + dnsKeyOwnerName, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException();

            string[] labels = ownerName.Split('.');
            string? nextDomain = null;

            for (int i = 0; i < labels.Length; i++)
            {
                if (nextDomain is null)
                    nextDomain = labels[labels.Length - 1 - i];
                else
                    nextDomain = labels[labels.Length - 1 - i] + "." + nextDomain;

                if (nextDomain.Length <= dnsKeyOwnerName.Length)
                    continue; //continue till current DNSKEY domain name

                //find DS
                IReadOnlyList<DnsResourceRecord>? nextDSRecords = await GetDSForAsync(nextDomain, @class, currentDnsKeyRecords, dnsClient, cache, udpPayloadSize, originalResponse, mldsaRequirements, context, cancellationToken);

                if (nextDSRecords is null)
                {
                    //zone is validated to be unsigned
                    return null;
                }
                else if (nextDSRecords.Count > 0)
                {
                    //get next DNSKEY
                    currentDnsKeyRecords = await GetDnsKeyForAsync(nextDSRecords, dnsClient, cache, udpPayloadSize, mldsaRequirements, context, cancellationToken);
                }
                else
                {
                    //NO DATA; must be a subdomain so next DNSKEY remains same
                }
            }

            return currentDnsKeyRecords;
        }

        private static string? GetAuthorityLookupName(DnsResourceRecord record)
        {
            if (record.Type == DnsResourceRecordType.DS)
                return DnsCache.GetParentZone(record.Name, true);

            if (record.RDATA is DnsNSECRecordData nsec)
            {
                bool hasNS = false;
                foreach (DnsResourceRecordType type in nsec.Types)
                {
                    if (type == DnsResourceRecordType.SOA)
                        return record.Name; //child-side apex NSEC

                    if (type == DnsResourceRecordType.NS)
                        hasNS = true;
                }

                if (hasNS)
                    return DnsCache.GetParentZone(record.Name, true); //parent-side delegation NSEC
            }

            return record.Name;
        }

        private static bool IsWithinZone(string? domain, string zone)
        {
            if (domain is null)
                return false;

            if (zone.Length == 0)
                return true;

            int offset = domain.Length - zone.Length;
            return (offset >= 0) && ((offset == 0) || (domain[offset - 1] == '.')) && domain.EndsWith(zone, StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsMldsaRequiredForName(string? domain, Dictionary<string, bool> mldsaRequirements)
        {
            while (domain is not null)
            {
                if (mldsaRequirements.TryGetValue(domain, out bool requireMldsa))
                    return requireMldsa;

                domain = DnsCache.GetParentZone(domain, true);
            }

            return false;
        }

        private static bool CrossesKnownMldsaBoundary(DnsResourceRecord record, string signer, Dictionary<string, bool> mldsaRequirements)
        {
            if (!mldsaRequirements.ContainsValue(true))
                return false;

            string? domain = record.Type == DnsResourceRecordType.NSEC3 ? DnsCache.GetParentZone(record.Name, true) : GetAuthorityLookupName(record);
            if (domain != null)
            {

                //Keep the additional authority restrictions local to the applicable strict policy.
                bool withinSigner = IsWithinZone(domain, signer);
                if ((!withinSigner || ((record.Type == DnsResourceRecordType.NSEC3) && !domain.Equals(signer, StringComparison.OrdinalIgnoreCase))) &&
                    (IsMldsaRequiredForName(record.Name, mldsaRequirements) || IsMldsaRequiredForName(domain, mldsaRequirements) || IsMldsaRequiredForName(signer, mldsaRequirements)))
                    return true;

                if (!withinSigner)
                    return false;

                //A known strict zone cannot be replaced by an ancestor's signature.
                //This does not discover previously unknown delegation boundaries.
                while (!domain!.Equals(signer, StringComparison.OrdinalIgnoreCase))
                {
                    if (mldsaRequirements.TryGetValue(domain, out bool requireMldsa) && requireMldsa)
                        return true;

                    domain = DnsCache.GetParentZone(domain, true);
                }
            }

            return false;
        }

        private static bool IsMldsaRequired(IReadOnlyList<DnsResourceRecord> dsRecords, string ownerName, DnsClass @class)
        {
            foreach (DnsResourceRecord record in dsRecords)
            {
                if ((record.Type == DnsResourceRecordType.DS) && record.Name.Equals(ownerName, StringComparison.OrdinalIgnoreCase) && (record.Class == @class) && (record.RDATA is DnsDSRecordData ds) && (ds.Algorithm == DnssecAlgorithm.MLDSA44) && DnsDSRecordData.IsDigestTypeSupported(ds.DigestType))
                    return true;
            }

            return false;
        }

        private static List<DnsResourceRecord> FindDsMatchedDnsKeys(IReadOnlyList<DnsResourceRecord> dnsKeyRecords, IReadOnlyList<DnsResourceRecord> lastDSRecords, string ownerName, DnsClass @class, bool requireMldsa, out bool tooManyKeyTagCollisions)
        {
            //find valid DNSKEY using DS digest
            if (lastDSRecords.Count > 1)
            {
                //reverse sort DS by digest type
                List<DnsResourceRecord> sortedLastDSRecords = new List<DnsResourceRecord>(lastDSRecords);
                sortedLastDSRecords.Sort(delegate (DnsResourceRecord x, DnsResourceRecord y)
                {
                    return (x.RDATA as DnsDSRecordData)!.DigestType.CompareTo((y.RDATA as DnsDSRecordData)!.DigestType) * -1;
                });

                lastDSRecords = sortedLastDSRecords;
            }

            List<DnsResourceRecord> sepDnsKeyRecords = new List<DnsResourceRecord>(2);
            tooManyKeyTagCollisions = false;

            foreach (DnsResourceRecord dnsKeyRecord in dnsKeyRecords)
            {
                if ((dnsKeyRecord.Type != DnsResourceRecordType.DNSKEY) || !dnsKeyRecord.Name.Equals(ownerName, StringComparison.OrdinalIgnoreCase) || (dnsKeyRecord.Class != @class))
                    continue;

                DnsDNSKEYRecordData dnsKey = (dnsKeyRecord.RDATA as DnsDNSKEYRecordData)!;

                if (dnsKey.Flags.HasFlag(DnsDnsKeyFlag.Revoke))
                    continue; //cannot use revoked DNSKEY to validate the DNSKEY response

                if (requireMldsa && (dnsKey.Algorithm != DnssecAlgorithm.MLDSA44))
                    continue;

                int maxKeyTagCollisions = KEY_TRAP_MAX_KEY_TAG_COLLISIONS;

                foreach (DnsResourceRecord dsRecord in lastDSRecords)
                {
                    if ((dsRecord.Type != DnsResourceRecordType.DS) || !dsRecord.Name.Equals(ownerName, StringComparison.OrdinalIgnoreCase) || (dsRecord.Class != @class))
                        continue;

                    DnsDSRecordData ds = (dsRecord.RDATA as DnsDSRecordData)!;

                    if ((ds.KeyTag == dnsKey.ComputedKeyTag) && (ds.Algorithm == dnsKey.Algorithm) && DnsDSRecordData.IsDigestTypeSupported(ds.DigestType))
                    {
                        //found DS
                        if (dnsKey.IsDnsKeyValid(dnsKeyRecord.Name, ds))
                        {
                            //found match
                            sepDnsKeyRecords.Add(dnsKeyRecord);
                            break;
                        }

                        maxKeyTagCollisions--;

                        if (maxKeyTagCollisions < 1)
                        {
                            tooManyKeyTagCollisions = true;
                            break; //too many key tag collisions
                        }
                    }
                }
            }

            return sepDnsKeyRecords;
        }

        private static Task ValidateDnsKeySignaturesAsync(DnsDatagram response, IReadOnlyList<DnsResourceRecord> matchedKeys, string ownerName, bool requireMldsa, ResolverContext? context)
        {
            //Use the proposed zone policy only within this DNSKEY authentication attempt.
            Dictionary<string, bool> dnsKeyRequirements = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase) { [ownerName] = requireMldsa };
            return DnssecValidateSignatureAsync(response, matchedKeys, null, dnsKeyRequirements, context);
        }

        private static async Task<IReadOnlyList<DnsResourceRecord>?> TryAuthenticateCachedDnsKeysAsync(DnsDatagram response, IReadOnlyList<DnsResourceRecord> dsRecords, DnsQuestionRecord question, ResolverContext? context)
        {
            if (response.RCODE != DnsResponseCode.NoError)
                return null;

            //Revalidate only the requested DNSKEY RRset. Cache records may be shared with other resolutions.
            List<DnsResourceRecord> answer = new List<DnsResourceRecord>(response.Answer.Count);
            foreach (DnsResourceRecord record in response.Answer)
            {
                if (!record.Name.Equals(question.Name, StringComparison.OrdinalIgnoreCase) || (record.Class != question.Class))
                    continue;

                if ((record.Type != DnsResourceRecordType.DNSKEY) && ((record.Type != DnsResourceRecordType.RRSIG) || ((record.RDATA as DnsRRSIGRecordData)!.TypeCovered != DnsResourceRecordType.DNSKEY)))
                    continue;

                answer.Add(CloneRecordForValidation(record));
            }

            List<DnsResourceRecord> matchedKeys = FindDsMatchedDnsKeys(answer, dsRecords, question.Name, question.Class, true, out _);
            if (matchedKeys.Count == 0)
                return null;

            //A fresh datagram keeps validation diagnostics separate from the cache response.
            DnsDatagram candidate = new DnsDatagram(response.Identifier, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.NoError, [question], answer);
            try
            {
                await ValidateDnsKeySignaturesAsync(candidate, matchedKeys, question.Name, true, context);
            }
            catch (DnsClientResponseDnssecValidationException)
            {
                return null; //resolve normally when cached authentication evidence is insufficient
            }

            foreach (DnsResourceRecord record in answer)
            {
                if ((record.Type == DnsResourceRecordType.DNSKEY) && (record.DnssecStatus != DnssecStatus.Secure))
                    return null;
            }

            return answer;
        }

        private static async Task<IReadOnlyList<DnsResourceRecord>> GetDnsKeyForAsync(IReadOnlyList<DnsResourceRecord> lastDSRecords, DnsClient dnsClient, IDnsCache cache, ushort udpPayloadSize, Dictionary<string, bool> mldsaRequirements, ResolverContext? context = null, CancellationToken cancellationToken = default)
        {
            DnsResourceRecord lastDSRecord = lastDSRecords[0];
            DnsQuestionRecord dnsKeyQuestion = new DnsQuestionRecord(lastDSRecord.Name, DnsResourceRecordType.DNSKEY, lastDSRecord.Class);
            bool requireMldsa = IsMldsaRequired(lastDSRecords, dnsKeyQuestion.Name, dnsKeyQuestion.Class);

            //Query cache without CD; request DNSSEC records when strict authentication is required.
            DnsDatagram cacheDnsKeyRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [dnsKeyQuestion], null, null, null, udpPayloadSize, requireMldsa ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None);
            DnsDatagram? cacheDnsKeyResponse = await QueryCacheAsync(cache, cacheDnsKeyRequest);
            if (cacheDnsKeyResponse is not null)
            {
                if (requireMldsa)
                {
                    IReadOnlyList<DnsResourceRecord>? authenticatedKeys = await TryAuthenticateCachedDnsKeysAsync(cacheDnsKeyResponse, lastDSRecords, dnsKeyQuestion, context);
                    if (authenticatedKeys is not null)
                    {
                        mldsaRequirements[dnsKeyQuestion.Name] = true;
                        return authenticatedKeys;
                    }
                }
                else if (cacheDnsKeyResponse.Answer.Count > 0)
                {
                    mldsaRequirements[dnsKeyQuestion.Name] = false;
                    return cacheDnsKeyResponse.Answer; //found in cache
                }

                //bad cache response; continue to resolve DNSKEY
            }

            //query name server
            DnsDatagram dnsKeyRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [dnsKeyQuestion], null, null, null, udpPayloadSize, EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram dnsKeyResponse = await dnsClient.InternalResolveAsync(dnsKeyRequest, async delegate (DnsDatagram dnsKeyResponse, CancellationToken cancellationToken1)
            {
                if (dnsKeyResponse.Answer.Count == 0)
                {
                    switch (dnsKeyResponse.RCODE)
                    {
                        case DnsResponseCode.NoError:
                            dnsKeyResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.DNSKEYMissing, "Attack detected! " + ((dnsKeyResponse.Metadata is null) || (dnsKeyResponse.Metadata.NameServer is null) ? "name server" : dnsKeyResponse.Metadata.NameServer.ToString()) + " returned no DNSKEYs for " + dnsKeyQuestion.Name.ToLowerInvariant());
                            cache.CacheResponse(dnsKeyResponse, true);

                            dnsKeyResponse.Metadata?.NameServer?.Metadata.MarkMisconfigured();

                            throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to missing DNSKEY records for owner name: " + dnsKeyQuestion.Name.ToLowerInvariant(), dnsKeyResponse);

                        default:
                            dnsKeyResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.DNSKEYMissing, "Attack detected! " + ((dnsKeyResponse.Metadata is null) || (dnsKeyResponse.Metadata.NameServer is null) ? "name server" : dnsKeyResponse.Metadata.NameServer.ToString()) + " returned RCODE=" + dnsKeyResponse.RCODE.ToString() + " for " + dnsKeyQuestion.ToString());
                            cache.CacheResponse(dnsKeyResponse, true);

                            dnsKeyResponse.Metadata?.NameServer?.Metadata.MarkMisconfigured();

                            throw new DnsClientResponseDnssecValidationException("Attack detected! Failed to resolve the request '" + dnsKeyResponse.Question[0].ToString() + "'. Received a response with RCODE: " + dnsKeyResponse.RCODE + ((dnsKeyResponse.Metadata is null) || (dnsKeyResponse.Metadata.NameServer is null) ? "" : " from Name server: " + dnsKeyResponse.Metadata.NameServer.ToString()), dnsKeyResponse);
                    }
                }

                List<DnsResourceRecord> sepDnsKeyRecords = FindDsMatchedDnsKeys(dnsKeyResponse.Answer, lastDSRecords, dnsKeyQuestion.Name, dnsKeyQuestion.Class, requireMldsa, out bool tooManyKeyTagCollisions);

                if (sepDnsKeyRecords.Count == 0)
                {
                    if (tooManyKeyTagCollisions)
                    {
                        dnsKeyResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.TooManyCryptoValidations, "Attack detected! Too many Key Tag collisions detected for " + dnsKeyQuestion.Name.ToLowerInvariant());
                        cache.CacheResponse(dnsKeyResponse, true);

                        dnsKeyResponse.Metadata?.NameServer?.Metadata.MarkMisconfigured();

                        throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due too many Key Tag collisions detected for owner name: " + dnsKeyQuestion.Name.ToLowerInvariant(), dnsKeyResponse);
                    }
                    else
                    {
                        string error = requireMldsa ? "No ML-DSA-44 DNSKEY matches the DS records for " : "Attack detected! No SEP matching the DS found for ";
                        dnsKeyResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.DNSKEYMissing, error + dnsKeyQuestion.Name.ToLowerInvariant());
                        cache.CacheResponse(dnsKeyResponse, true);

                        dnsKeyResponse.Metadata?.NameServer?.Metadata.MarkMisconfigured();

                        throw new DnsClientResponseDnssecValidationException(requireMldsa ? "DNSSEC validation failed: " + error + dnsKeyQuestion.Name.ToLowerInvariant() : "Attack detected! DNSSEC validation failed due to unable to find a SEP DNSKEY matching the DS for owner name: " + dnsKeyQuestion.Name.ToLowerInvariant(), dnsKeyResponse);
                    }
                }

                if (DnsDSRecordData.IsAnyDnssecAlgorithmSupported(lastDSRecords) && !DnsDNSKEYRecordData.IsAnyDnssecAlgorithmSupported(sepDnsKeyRecords))
                {
                    foreach (DnsResourceRecord sepDnsKeyRecord in sepDnsKeyRecords)
                        dnsKeyResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.UnsupportedDnsKeyAlgorithm, sepDnsKeyRecord.Name.ToLowerInvariant() + "; keyTag: " + (sepDnsKeyRecord.RDATA as DnsDNSKEYRecordData)!.ComputedKeyTag);

                    dnsKeyResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.DNSKEYMissing, "Attack detected! No SEP matching the DS found for " + dnsKeyQuestion.Name.ToLowerInvariant());
                    cache.CacheResponse(dnsKeyResponse, true);

                    dnsKeyResponse.Metadata?.NameServer?.Metadata.MarkMisconfigured();

                    throw new DnsClientResponseDnssecValidationException("Attack detected! DNSSEC validation failed due to unable to find a SEP DNSKEY matching the DS for owner name: " + dnsKeyQuestion.Name.ToLowerInvariant(), dnsKeyResponse);
                }

                //validate signature for DNSKEY response
                try
                {
                    await ValidateDnsKeySignaturesAsync(dnsKeyResponse, sepDnsKeyRecords, dnsKeyQuestion.Name, requireMldsa, context);
                }
                catch (DnsClientResponseDnssecValidationException ex)
                {
                    cache.CacheResponse(ex.Response, true);
                    throw;
                }

                return dnsKeyResponse;
            }, false, context, cancellationToken);

            cache.CacheResponse(dnsKeyResponse);
            mldsaRequirements[dnsKeyQuestion.Name] = requireMldsa;

            return dnsKeyResponse.Answer;
        }

        private static async Task<Tuple<bool, IReadOnlyList<DnsResourceRecord>?>> AuthenticateStrictDSResponseAsync(DnsDatagram response, DnsQuestionRecord question, IReadOnlyList<DnsResourceRecord> currentDnsKeyRecords, ResolverContext? context)
        {
            //Only the currently authenticated parent zone may authenticate its delegation evidence.
            Dictionary<string, bool> parentPolicy = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase) { [currentDnsKeyRecords[0].Name] = true };
            await DnssecValidateSignatureAsync(response, currentDnsKeyRecords, null, parentPolicy, context);

            bool hasDenial = false;
            foreach (DnsResourceRecord record in response.Authority)
            {
                if ((record.Type == DnsResourceRecordType.NSEC) || (record.Type == DnsResourceRecordType.NSEC3))
                {
                    if ((record.Class != question.Class) || (record.DnssecStatus != DnssecStatus.Secure))
                        return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(false, null);

                    hasDenial = true;
                }
            }

            //A response code alone cannot establish authenticated absence of a delegation.
            if (response.RCODE == DnsResponseCode.NxDomain)
            {
                if (!hasDenial)
                    return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(false, null);

                DnssecProofOfNonExistence proof = await GetValidatedProofOfNonExistenceAsync(response, question.Name, DnsResourceRecordType.DS, context);
                return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(proof == DnssecProofOfNonExistence.NxDomain || proof == DnssecProofOfNonExistence.OptOut, null);
            }

            bool hasAnswer = false;
            foreach (DnsResourceRecord record in response.Answer)
            {
                if (((record.Type == DnsResourceRecordType.DS) || (record.Type == DnsResourceRecordType.CNAME)) && record.Name.Equals(question.Name, StringComparison.OrdinalIgnoreCase))
                {
                    if ((record.Class != question.Class) || (record.DnssecStatus != DnssecStatus.Secure))
                        return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(false, null);

                    hasAnswer = true;
                }
            }

            if (!hasAnswer && !hasDenial)
                return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(false, null);

            return await TryGetDSFromResponseAsync(response, question.Name, context);
        }

        private static DnsResourceRecord CloneRecordForValidation(DnsResourceRecord record)
        {
            DnsResourceRecord copy = record.CloneAs(record.Type);
            copy.SetDnssecStatus(DnssecStatus.Unknown, true);
            return copy;
        }

        private static List<DnsResourceRecord> CloneRecordsForValidation(IReadOnlyList<DnsResourceRecord> records)
        {
            List<DnsResourceRecord> copies = new List<DnsResourceRecord>(records.Count);
            foreach (DnsResourceRecord record in records)
                copies.Add(CloneRecordForValidation(record));

            return copies;
        }

        private static DnsDatagram CopyDSResponseForValidation(DnsDatagram response, DnsQuestionRecord question)
        {
            return new DnsDatagram(response.Identifier, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, response.RCODE, [question], CloneRecordsForValidation(response.Answer), CloneRecordsForValidation(response.Authority));
        }

        private static async Task<IReadOnlyList<DnsResourceRecord>?> GetDSForAsync(string ownerName, DnsClass @class, IReadOnlyList<DnsResourceRecord> currentDnsKeyRecords, DnsClient dnsClient, IDnsCache cache, ushort udpPayloadSize, DnsDatagram originalResponse, Dictionary<string, bool> mldsaRequirements, ResolverContext? context = null, CancellationToken cancellationToken = default)
        {
            string dnsKeyOwnerName = currentDnsKeyRecords[0].Name;

            if (ownerName.Equals(dnsKeyOwnerName, StringComparison.OrdinalIgnoreCase) || ((dnsKeyOwnerName.Length > 0) && !ownerName.EndsWith("." + dnsKeyOwnerName, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException();

            DnsQuestionRecord dsQuestion = new DnsQuestionRecord(ownerName, DnsResourceRecordType.DS, @class);
            bool requireMldsa = mldsaRequirements.TryGetValue(dnsKeyOwnerName, out bool strictParent) && strictParent;

            //query cache with no CD flag to not get response from "bad cache" and DO flag to get DNSSEC records for correctly reading DS from response
            DnsDatagram cacheDSRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, [dsQuestion], null, null, null, udpPayloadSize, EDnsHeaderFlags.DNSSEC_OK);
            DnsDatagram? cacheDSResponse = await QueryCacheAsync(cache, cacheDSRequest);
            if (cacheDSResponse is not null)
            {
                Tuple<bool, IReadOnlyList<DnsResourceRecord>?>? tupleCacheDSRecords = null;
                if (requireMldsa)
                {
                    cacheDSResponse = CopyDSResponseForValidation(cacheDSResponse, dsQuestion);
                    try
                    {
                        tupleCacheDSRecords = await AuthenticateStrictDSResponseAsync(cacheDSResponse, dsQuestion, currentDnsKeyRecords, context);
                    }
                    catch (DnsClientResponseDnssecValidationException)
                    {
                        //Insufficient cached evidence; resolve normally with the same resource limits.
                    }
                }
                else
                {
                    tupleCacheDSRecords = await TryGetDSFromResponseAsync(cacheDSResponse, ownerName, context);
                }

                if ((tupleCacheDSRecords is not null) && tupleCacheDSRecords.Item1)
                {
                    IReadOnlyList<DnsResourceRecord>? cacheDSRecords = tupleCacheDSRecords.Item2;

                    if (cacheDSRecords is null)
                        originalResponse.AddDnsClientExtendedErrorsFrom(cacheDSResponse);

                    return cacheDSRecords;
                }

                //bad cache response; continue to resolve DS
            }

            //query dns server
            DnsDatagram dsRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [dsQuestion], null, null, null, udpPayloadSize, EDnsHeaderFlags.DNSSEC_OK);
            IReadOnlyList<DnsResourceRecord>? dsRecords = []; //default NO DATA response so that DNSKEY remains same

            try
            {
                _ = await dnsClient.InternalResolveAsync(dsRequest, async delegate (DnsDatagram dsResponse, CancellationToken cancellationToken1)
                {
                    Tuple<bool, IReadOnlyList<DnsResourceRecord>?> tupleDsRecords;
                    if (requireMldsa)
                    {
                        tupleDsRecords = await AuthenticateStrictDSResponseAsync(dsResponse, dsQuestion, currentDnsKeyRecords, context);
                    }
                    else
                    {
                        //validate signature for DS response
                        await DnssecValidateSignatureAsync(dsResponse, currentDnsKeyRecords, null, mldsaRequirements, context);
                        tupleDsRecords = await TryGetDSFromResponseAsync(dsResponse, ownerName, context);
                    }
                    if (tupleDsRecords.Item1)
                    {
                        dsRecords = tupleDsRecords.Item2;

                        if (dsRecords is null)
                            originalResponse.AddDnsClientExtendedErrorsFrom(dsResponse);

                        cache.CacheResponse(dsResponse);
                        return dsResponse;
                    }

                    switch (dsResponse.RCODE)
                    {
                        case DnsResponseCode.NoError:
                        case DnsResponseCode.NxDomain:
                            dsResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.DnssecIndeterminate, ((dsResponse.Metadata is null) || (dsResponse.Metadata.NameServer is null) ? "name server" : dsResponse.Metadata.NameServer.ToString()) + " returned no DS for " + ownerName.ToLowerInvariant());
                            cache.CacheResponse(dsResponse, true);
                            throw new DnsClientResponseDnssecValidationException("DNSSEC validation failed due to missing DS records for owner name: " + ownerName.ToLowerInvariant(), dsResponse);

                        default:
                            dsResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.DnssecIndeterminate, "Attack detected! " + ((dsResponse.Metadata is null) || (dsResponse.Metadata.NameServer is null) ? "name server" : dsResponse.Metadata.NameServer.ToString()) + " returned RCODE=" + dsResponse.RCODE.ToString() + " for " + dsQuestion.ToString());
                            cache.CacheResponse(dsResponse, true);
                            throw new DnsClientResponseDnssecValidationException("Attack detected! Failed to resolve the request '" + dsResponse.Question[0].ToString() + "'. Received a response with RCODE: " + dsResponse.RCODE + ((dsResponse.Metadata is null) || (dsResponse.Metadata.NameServer is null) ? "" : " from Name server: " + dsResponse.Metadata.NameServer.ToString()), dsResponse);
                    }
                }, false, context, cancellationToken);
            }
            catch (DnsClientResponseDnssecValidationException ex)
            {
                //check if owner name is a CNAME
                foreach (DnsResourceRecord record in ex.Response.Answer)
                {
                    if ((record.Type == DnsResourceRecordType.CNAME) && record.Name.Equals(ownerName, StringComparison.OrdinalIgnoreCase))
                    {
                        if (record.DnssecStatus == DnssecStatus.Secure)
                            return []; //NO DATA case since a secure CNAME was found instead of DS

                        //CNAME found but is not secure
                        break;
                    }
                }

                cache.CacheResponse(ex.Response, true);
                throw;
            }

            return dsRecords;
        }

        private static bool HasUsableDSRecords(DnsDatagram response, IReadOnlyList<DnsResourceRecord> dsRecords, string ownerName)
        {
            //RFC 6840 section 5.2: disregard DS records with an unsupported digest or algorithm.
            bool hasSupportedDigest = false;

            foreach (DnsResourceRecord record in dsRecords)
            {
                DnsDSRecordData ds = (DnsDSRecordData)record.RDATA;

                if (!DnsDSRecordData.IsDigestTypeSupported(ds.DigestType))
                    continue;

                hasSupportedDigest = true;

                if (DnsDSRecordData.IsDnssecAlgorithmSupported(ds.Algorithm))
                    return true;
            }

            response.AddDnsClientExtendedError(hasSupportedDigest ? EDnsExtendedDnsErrorCode.UnsupportedDnsKeyAlgorithm : EDnsExtendedDnsErrorCode.UnsupportedDsDigestType, ownerName.ToLowerInvariant());
            return false;
        }

        private static async Task<Tuple<bool, IReadOnlyList<DnsResourceRecord>?>> TryGetDSFromResponseAsync(DnsDatagram response, string ownerName, ResolverContext? context = null)
        {
            IReadOnlyList<DnsResourceRecord>? dsRecords;

            switch (response.RCODE)
            {
                case DnsResponseCode.NxDomain:
                    //NX Domain was already validated thus DS does not exists
                    dsRecords = null;
                    return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);

                case DnsResponseCode.NoError:
                    if ((response.Question[0].Type == DnsResourceRecordType.DS) && response.Question[0].Name.Equals(ownerName, StringComparison.OrdinalIgnoreCase))
                    {
                        //DS query response
                        if (response.Answer.Count > 0)
                        {
                            dsRecords = GetFilterdDSRecords(response.Answer, ownerName);
                            if (dsRecords.Count > 0)
                            {
                                //If the validator does not support any of the algorithms listed in an
                                //authenticated DS RRset, then the resolver has no supported
                                //authentication path leading from the parent to the child.  The
                                //resolver should treat this case as it would the case of an
                                //authenticated NSEC RRset proving that no DS RRset exists, as
                                //described above.

                                if (!HasUsableDSRecords(response, dsRecords, ownerName))
                                {
                                    dsRecords = null;
                                    return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);
                                }

                                foreach (DnsResourceRecord dsRecord in dsRecords)
                                {
                                    if (dsRecord.DnssecStatus == DnssecStatus.Insecure)
                                    {
                                        //found DS marked as insecure so the zone is considered as insecure
                                        dsRecords = null;
                                        return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);
                                    }
                                }

                                return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);
                            }

                            //check if owner name is a CNAME
                            foreach (DnsResourceRecord record in response.Answer)
                            {
                                if ((record.Type == DnsResourceRecordType.CNAME) && record.Name.Equals(ownerName, StringComparison.OrdinalIgnoreCase))
                                {
                                    if (record.DnssecStatus == DnssecStatus.Secure)
                                        return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords); //NO DATA case since a secure CNAME was found instead of DS

                                    //CNAME found but is not secure
                                    break;
                                }
                            }
                        }
                        else if (response.Authority.Count > 0)
                        {
                            //validate if DS records are really missing
                            DnssecProofOfNonExistence proofOfNonExistence = await GetValidatedProofOfNonExistenceAsync(response, ownerName, DnsResourceRecordType.DS, context);
                            switch (proofOfNonExistence)
                            {
                                case DnssecProofOfNonExistence.InsecureDelegation:
                                case DnssecProofOfNonExistence.OptOut:
                                case DnssecProofOfNonExistence.UnsupportedNSEC3IterationsValue:
                                    //proved that DS is missing and the zone is unsigned
                                    dsRecords = null;
                                    return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);

                                case DnssecProofOfNonExistence.NoData:
                                    //NO DATA; must be a sub domain
                                    dsRecords = Array.Empty<DnsResourceRecord>();
                                    return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);
                            }

                            //check if response is from dnssec validated unsigned zone
                            DnsResourceRecord? firstAuthority = response.FindFirstAuthorityRecord();
                            if ((firstAuthority!.Type == DnsResourceRecordType.SOA) && (firstAuthority.DnssecStatus == DnssecStatus.Insecure))
                            {
                                //NO DATA; zone is unsigned
                                dsRecords = null;
                                return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);
                            }
                        }
                    }
                    else
                    {
                        //referral response
                        DnsResourceRecord? firstAuthority = response.FindFirstAuthorityRecord();
                        if ((firstAuthority is not null) && (firstAuthority.Type == DnsResourceRecordType.NS) && (firstAuthority.DnssecStatus == DnssecStatus.Insecure))
                        {
                            //referral response is from unsigned zone
                            dsRecords = null;
                            return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);
                        }

                        dsRecords = GetFilterdDSRecords(response.Authority, ownerName);
                        if (dsRecords.Count > 0)
                        {
                            //If the validator does not support any of the algorithms listed in an
                            //authenticated DS RRset, then the resolver has no supported
                            //authentication path leading from the parent to the child.  The
                            //resolver should treat this case as it would the case of an
                            //authenticated NSEC RRset proving that no DS RRset exists, as
                            //described above.

                            if (!HasUsableDSRecords(response, dsRecords, ownerName))
                            {
                                dsRecords = null;
                                return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);
                            }

                            foreach (DnsResourceRecord dsRecord in dsRecords)
                            {
                                if (dsRecord.DnssecStatus == DnssecStatus.Insecure)
                                {
                                    //found DS marked as insecure so the zone is considered as insecure
                                    dsRecords = null;
                                    return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);
                                }
                            }

                            return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);
                        }

                        //validate if DS records are really missing
                        DnssecProofOfNonExistence proofOfNonExistence = await GetValidatedProofOfNonExistenceAsync(response, ownerName, DnsResourceRecordType.DS, context);
                        switch (proofOfNonExistence)
                        {
                            case DnssecProofOfNonExistence.InsecureDelegation:
                            case DnssecProofOfNonExistence.OptOut:
                            case DnssecProofOfNonExistence.UnsupportedNSEC3IterationsValue:
                                //proved that DS is missing and the zone is unsigned
                                dsRecords = null;
                                return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);

                            case DnssecProofOfNonExistence.NoData:
                                //NO DATA; must be a sub domain
                                dsRecords = Array.Empty<DnsResourceRecord>();
                                return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(true, dsRecords);
                        }
                    }
                    break;
            }

            //could not find DS records or proof of non-existence
            dsRecords = null;
            return new Tuple<bool, IReadOnlyList<DnsResourceRecord>?>(false, dsRecords);
        }

        private static List<DnsResourceRecord> GetFilterdDSRecords(IReadOnlyList<DnsResourceRecord> records, string ownerName)
        {
            List<DnsResourceRecord> dsRecords = new List<DnsResourceRecord>(2);

            foreach (DnsResourceRecord record in records)
            {
                if ((record.Type == DnsResourceRecordType.DS) && record.Name.Equals(ownerName, StringComparison.OrdinalIgnoreCase))
                    dsRecords.Add(record);
            }

            return dsRecords;
        }

        private static async Task<DnssecProofOfNonExistence> GetValidatedProofOfNonExistenceAsync(DnsDatagram response, string domain, DnsResourceRecordType type, ResolverContext? context = null, bool wildcardAnswerValidation = false, string? wildcardNextCloserName = null, string? wildcardZoneName = null, DnsClass? strictWildcardClass = null)
        {
            IReadOnlyList<DnsResourceRecord> proofRecords = response.Authority;
            if (strictWildcardClass.HasValue)
            {
                //Strict wildcard authentication requires denial evidence authenticated by the same signing zone.
                List<DnsResourceRecord> authenticatedProofs = new List<DnsResourceRecord>();
                foreach (DnsResourceRecord record in response.Authority)
                {
                    if (((record.Type != DnsResourceRecordType.NSEC) && (record.Type != DnsResourceRecordType.NSEC3)) ||
                        (record.Class != strictWildcardClass.Value) || (record.DnssecStatus != DnssecStatus.Secure))
                        continue;

                    foreach (DnsResourceRecord signature in response.Authority)
                    {
                        if ((signature.Type == DnsResourceRecordType.RRSIG) && (signature.DnssecStatus == DnssecStatus.Secure) &&
                            (signature.Class == record.Class) && signature.Name.Equals(record.Name, StringComparison.OrdinalIgnoreCase) &&
                            (signature.RDATA is DnsRRSIGRecordData rrsig) && (rrsig.TypeCovered == record.Type) &&
                            (rrsig.Algorithm == DnssecAlgorithm.MLDSA44) && rrsig.SignersName.Equals(wildcardZoneName, StringComparison.OrdinalIgnoreCase))
                        {
                            authenticatedProofs.Add(record);
                            break;
                        }
                    }
                }

                proofRecords = authenticatedProofs;
            }

            //authority section may contain both NSEC and NSEC3 records corresponding to different CNAME records in answer section
            bool hasNSEC = false;
            bool hasNSEC3 = false;

            foreach (DnsResourceRecord record in proofRecords)
            {
                switch (record.Type)
                {
                    case DnsResourceRecordType.NSEC:
                        hasNSEC = true;
                        break;

                    case DnsResourceRecordType.NSEC3:
                        hasNSEC3 = true;
                        break;
                }
            }

            if (hasNSEC)
            {
                DnssecProofOfNonExistence proof = DnsNSECRecordData.GetValidatedProofOfNonExistence(proofRecords, domain, type, wildcardAnswerValidation);
                if (proof != DnssecProofOfNonExistence.NoProof)
                    return proof;
            }

            if (hasNSEC3)
            {
                DnssecProofOfNonExistence proof = await DnsNSEC3RecordData.GetValidatedProofOfNonExistenceAsync(proofRecords, domain, type, wildcardAnswerValidation, wildcardNextCloserName, wildcardZoneName, context);
                if (proof == DnssecProofOfNonExistence.UnsupportedNSEC3IterationsValue)
                {
                    foreach (DnsResourceRecord authority in response.Authority)
                    {
                        if ((authority.Type == DnsResourceRecordType.SOA) || (authority.Type == DnsResourceRecordType.NS))
                        {
                            response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.UnsupportedNSEC3IterationsValue, "NSEC3 iterations > " + MAX_NSEC3_ITERATIONS + " not supported for " + authority.Name.ToLowerInvariant() + ".");
                            break;
                        }
                    }
                }

                return proof;
            }

            return DnssecProofOfNonExistence.NoProof;
        }

        private static IReadOnlyCollection<string> FindSignersNames(DnsDatagram response, Dictionary<string, bool>? mldsaRequirements = null)
        {
            if ((response.Answer.Count == 0) && (response.Authority.Count == 0))
            {
                switch (response.RCODE)
                {
                    case DnsResponseCode.NoError:
                    case DnsResponseCode.NxDomain:
                        if (response.Question.Count > 0)
                            return new string[] { response.Question[0].Name }; //return qname to allow validating insecure domains

                        return Array.Empty<string>();

                    default:
                        return Array.Empty<string>();
                }
            }
            else
            {
                List<string> signersNames = new List<string>();

                FindSignersNames(response.Answer, signersNames, false, mldsaRequirements);
                FindSignersNames(response.Authority, signersNames, true, mldsaRequirements);

                return signersNames;
            }
        }

        private static void FindSignersNames(IReadOnlyList<DnsResourceRecord> records, List<string> signersNames, bool isAuthoritySection, Dictionary<string, bool>? mldsaRequirements)
        {
            foreach (DnsResourceRecord record in records)
            {
                switch (record.Type)
                {
                    case DnsResourceRecordType.RRSIG:
                    case DnsResourceRecordType.OPT:
                        continue;
                }

                if (record.Name.Length == 0)
                    continue; //skip root zone

                bool isRecordCovered = false;

                foreach (DnsResourceRecord rrsigRecord in records)
                {
                    if (rrsigRecord.Type != DnsResourceRecordType.RRSIG)
                        continue;

                    DnsRRSIGRecordData rrsig = (rrsigRecord.RDATA as DnsRRSIGRecordData)!;

                    //The RRSIG RR's Signer's Name field MUST be the name of the zone that contains the RRset.
                    if ((rrsig.SignersName.Length > 0) && !rrsigRecord.Name.Equals(rrsig.SignersName, StringComparison.OrdinalIgnoreCase) && !rrsigRecord.Name.EndsWith("." + rrsig.SignersName, StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (rrsigRecord.Name.Equals(record.Name, StringComparison.OrdinalIgnoreCase))
                    {
                        if (rrsig.TypeCovered == record.Type)
                        {
                            string signersName = rrsig.SignersName;
                            isRecordCovered = true;

                            //Do not discover an ancestor key for a signature that cannot cover a known strict zone.
                            if ((mldsaRequirements is not null) && CrossesKnownMldsaBoundary(record, signersName, mldsaRequirements))
                                continue;

                            if (!signersNames.Contains(signersName))
                                signersNames.Add(signersName);

                            break;
                        }
                    }
                    else if ((record.Type == DnsResourceRecordType.CNAME) && record.Name.EndsWith("." + rrsigRecord.Name, StringComparison.OrdinalIgnoreCase) && (rrsig.TypeCovered == DnsResourceRecordType.DNAME))
                    {
                        isRecordCovered = true;
                        break;
                    }
                }

                if (!isRecordCovered)
                {
                    if (isAuthoritySection && (record.Type == DnsResourceRecordType.NS))
                    {
                        //ignore record
                    }
                    else
                    {
                        string signersName = record.Name;

                        if (!signersNames.Contains(signersName))
                            signersNames.Add(signersName);
                    }
                }
            }
        }

        private static bool IsDomainUnsigned(string domain, IReadOnlyList<string>? unsignedZones, Dictionary<string, bool> mldsaRequirements)
        {
            if (unsignedZones is null)
                return false;

            foreach (string unsignedZone in unsignedZones)
            {
                if (domain.Equals(unsignedZone, StringComparison.OrdinalIgnoreCase) || domain.EndsWith("." + unsignedZone, StringComparison.OrdinalIgnoreCase))
                {
                    bool coveredByStrictZone = false;
                    foreach (KeyValuePair<string, bool> policy in mldsaRequirements)
                    {
                        if (policy.Value && IsWithinZone(domain, policy.Key) && IsWithinZone(policy.Key, unsignedZone))
                        {
                            coveredByStrictZone = true;
                            break;
                        }
                    }

                    if (!coveredByStrictZone)
                        return true;
                }
            }

            return false;
        }

        internal static DnsDatagram SanitizeResponseAnswerForQName(DnsDatagram response)
        {
            if (response.Answer.Count == 0)
                return response;

            //keep only relevant answer records and indirectly sort the records by qname order
            List<DnsResourceRecord> newAnswers = new List<DnsResourceRecord>(response.Answer.Count);

            foreach (DnsQuestionRecord question in response.Question)
            {
                string? qName = question.Name;

                do
                {
                    string? nextQName = null;

                    foreach (DnsResourceRecord answer in response.Answer)
                    {
                        if (qName.Equals(answer.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            switch (answer.Type)
                            {
                                case DnsResourceRecordType.CNAME:
                                    newAnswers.Add(answer);

                                    nextQName = (answer.RDATA as DnsCNAMERecordData)!.Domain;

                                    if (nextQName.Equals(qName, StringComparison.OrdinalIgnoreCase))
                                        nextQName = null;

                                    break;

                                case DnsResourceRecordType.RRSIG:
                                    newAnswers.Add(answer);
                                    break;

                                default:
                                    if ((question.Type == answer.Type) || (question.Type == DnsResourceRecordType.ANY))
                                        newAnswers.Add(answer);

                                    break;
                            }
                        }
                        else if ((answer.Type == DnsResourceRecordType.DNAME) && qName.EndsWith("." + answer.Name, StringComparison.OrdinalIgnoreCase))
                        {
                            //found DNAME
                            newAnswers.Add(answer);

                            //include RRSIG for DNAME
                            foreach (DnsResourceRecord rrsigRecord in response.Answer)
                            {
                                if (rrsigRecord.RDATA is DnsRRSIGRecordData rrsig && (rrsig.TypeCovered == DnsResourceRecordType.DNAME) && rrsigRecord.Name.Equals(answer.Name, StringComparison.OrdinalIgnoreCase))
                                {
                                    //found RRSIG for DNAME
                                    newAnswers.Add(rrsigRecord);
                                    break;
                                }
                            }
                        }
                    }

                    qName = nextQName;
                }
                while ((qName is not null) && (newAnswers.Count < response.Answer.Count));
            }

            return response.CloneInternal(answer: newAnswers);
        }

        private static DnsDatagram SanitizeResponseAnswerForZoneCut(DnsDatagram response, string zoneCut)
        {
            if (zoneCut.Length == 0)
                return response; //zone cut is root, do nothing

            if (response.Answer.Count == 0)
                return response;

            //keep answers records only in the zone cut
            bool answerNotInZoneCut = false;
            string zoneCutEnd = "." + zoneCut;

            foreach (DnsResourceRecord answer in response.Answer)
            {
                if (!answer.Name.Equals(zoneCut, StringComparison.OrdinalIgnoreCase) && !answer.Name.EndsWith(zoneCutEnd, StringComparison.OrdinalIgnoreCase))
                {
                    answerNotInZoneCut = true;
                    break;
                }
            }

            if (!answerNotInZoneCut)
                return response;

            List<DnsResourceRecord> newAnswers = new List<DnsResourceRecord>(response.Answer.Count);

            foreach (DnsResourceRecord answer in response.Answer)
            {
                if (answer.Name.Equals(zoneCut, StringComparison.OrdinalIgnoreCase) || answer.Name.EndsWith(zoneCutEnd, StringComparison.OrdinalIgnoreCase))
                    newAnswers.Add(answer);
            }

            return response.CloneInternal(answer: newAnswers);
        }

        private static DnsDatagram SanitizeResponseAuthorityForZoneCut(DnsDatagram response, string zoneCut)
        {
            if (zoneCut.Length == 0)
                return response; //zone cut is root, do nothing

            if (response.Authority.Count == 0)
                return response;

            //remove records from authority section that are not in the zone cut
            bool authorityNotInZoneCut = false;
            string zoneCutEnd = "." + zoneCut;

            foreach (DnsResourceRecord authority in response.Authority)
            {
                if (!authority.Name.Equals(zoneCut, StringComparison.OrdinalIgnoreCase) && !authority.Name.EndsWith(zoneCutEnd, StringComparison.OrdinalIgnoreCase))
                {
                    authorityNotInZoneCut = true;
                    break;
                }
            }

            if (!authorityNotInZoneCut)
                return response;

            List<DnsResourceRecord> newAuthority = new List<DnsResourceRecord>(response.Authority.Count);

            foreach (DnsResourceRecord authority in response.Authority)
            {
                if (authority.Name.Equals(zoneCut, StringComparison.OrdinalIgnoreCase) || authority.Name.EndsWith(zoneCutEnd, StringComparison.OrdinalIgnoreCase))
                    newAuthority.Add(authority);
            }

            if (response.RCODE == DnsResponseCode.NxDomain)
            {
                DnsResourceRecord? firstAuthority = response.FindFirstAuthorityRecord();
                if ((firstAuthority is not null) && (firstAuthority.Type == DnsResourceRecordType.SOA))
                {
                    if (!firstAuthority.Name.Equals(zoneCut, StringComparison.OrdinalIgnoreCase) && !firstAuthority.Name.EndsWith(zoneCutEnd, StringComparison.OrdinalIgnoreCase))
                    {
                        //SOA not in zone cut so RCODE must be reset to NoError to avoid DNSSEC validation issues
                        return response.CloneInternal(rcode: DnsResponseCode.NoError, authority: newAuthority);
                    }
                }
            }

            return response.CloneInternal(authority: newAuthority);
        }

        private static DnsDatagram SanitizeResponseAdditionalForZoneCut(DnsDatagram response, string zoneCut)
        {
            if (zoneCut.Length == 0)
                return response; //zone cut is root, do nothing

            if (response.Additional.Count == 0)
                return response;

            //remove records from additional section that are not in the zone cut
            bool additionalNotInZoneCut = false;
            string zoneCutEnd = "." + zoneCut;

            foreach (DnsResourceRecord additional in response.Additional)
            {
                if ((additional.Type == DnsResourceRecordType.OPT) && (additional.Name.Length == 0))
                    continue;

                if (!additional.Name.Equals(zoneCut, StringComparison.OrdinalIgnoreCase) && !additional.Name.EndsWith(zoneCutEnd, StringComparison.OrdinalIgnoreCase))
                {
                    additionalNotInZoneCut = true;
                    break;
                }
            }

            if (!additionalNotInZoneCut)
                return response;

            List<DnsResourceRecord> newAdditional = new List<DnsResourceRecord>(response.Additional.Count);

            foreach (DnsResourceRecord additional in response.Additional)
            {
                if ((additional.Type == DnsResourceRecordType.OPT) && (additional.Name.Length == 0))
                {
                    newAdditional.Add(additional);
                    continue;
                }

                if (additional.Name.Equals(zoneCut, StringComparison.OrdinalIgnoreCase) || additional.Name.EndsWith(zoneCutEnd, StringComparison.OrdinalIgnoreCase))
                    newAdditional.Add(additional);
            }

            return response.CloneInternal(additional: newAdditional);
        }

        private static DnsDatagram SanitizeResponseAfterDnssecValidation(DnsDatagram response)
        {
            List<DnsResourceRecord>? newAnswer = null;
            List<DnsResourceRecord>? newAuthority = null;

            foreach (DnsResourceRecord record in response.Answer)
            {
                if (record.DnssecStatus != DnssecStatus.Indeterminate)
                    continue;

                //remove indeterminate records from answer
                newAnswer = new List<DnsResourceRecord>(response.Answer.Count);

                foreach (DnsResourceRecord record2 in response.Answer)
                {
                    if (record2.DnssecStatus == DnssecStatus.Indeterminate)
                        continue;

                    newAnswer.Add(record2);
                }

                break;
            }

            foreach (DnsResourceRecord record in response.Authority)
            {
                if (record.DnssecStatus != DnssecStatus.Indeterminate)
                    continue;

                if (record.Type == DnsResourceRecordType.NS)
                    continue;

                //remove indeterminate records from authority except for NS
                newAuthority = new List<DnsResourceRecord>(response.Authority.Count);

                foreach (DnsResourceRecord record2 in response.Authority)
                {
                    if (record2.DnssecStatus == DnssecStatus.Indeterminate)
                    {
                        if (record2.Type != DnsResourceRecordType.NS)
                            continue;
                    }

                    newAuthority.Add(record2);
                }

                break;
            }

            if ((newAnswer is null) && (newAuthority is null))
                return response;

            return response.CloneInternal(answer: newAnswer, authority: newAuthority);
        }

        private static DnsDatagram GetMinimalResponseWithoutNSAndGlue(DnsDatagram response)
        {
            bool foundNS = false;

            foreach (DnsResourceRecord record in response.Authority)
            {
                if (record.Type == DnsResourceRecordType.NS)
                {
                    foundNS = true;
                    break;
                }
            }

            IReadOnlyList<DnsResourceRecord> authority;

            if (foundNS)
            {
                //remove NS from authority
                List<DnsResourceRecord> newAuthority = new List<DnsResourceRecord>();

                foreach (DnsResourceRecord record in response.Authority)
                {
                    switch (record.Type)
                    {
                        case DnsResourceRecordType.NS:
                        case DnsResourceRecordType.DS:
                            break;

                        case DnsResourceRecordType.RRSIG:
                            switch ((record.RDATA as DnsRRSIGRecordData)!.TypeCovered)
                            {
                                case DnsResourceRecordType.NS:
                                case DnsResourceRecordType.DS:
                                    break;

                                default:
                                    newAuthority.Add(record);
                                    break;
                            }
                            break;

                        default:
                            newAuthority.Add(record);
                            break;
                    }
                }

                authority = newAuthority;
            }
            else
            {
                authority = response.Authority;
            }

            bool foundIndeterminate = false;

            if (!foundNS)
            {
                foreach (DnsResourceRecord additionalRecord in response.Additional)
                {
                    switch (additionalRecord.DnssecStatus)
                    {
                        case DnssecStatus.Disabled:
                        case DnssecStatus.Secure:
                        case DnssecStatus.Insecure:
                            continue;
                    }

                    foundIndeterminate = true;
                    break;
                }
            }

            //remove glue and Indeterminate records from additional
            if (foundNS || foundIndeterminate)
            {
                IReadOnlyList<DnsResourceRecord> additional;

                if ((response.Additional.Count == 0) || ((response.Additional.Count == 1) && (response.Additional[0].Type == DnsResourceRecordType.OPT)))
                {
                    additional = response.Additional;
                }
                else
                {
                    List<DnsResourceRecord> newAdditional = new List<DnsResourceRecord>();

                    foreach (DnsResourceRecord additionalRecord in response.Additional)
                    {
                        switch (additionalRecord.DnssecStatus)
                        {
                            case DnssecStatus.Disabled:
                            case DnssecStatus.Secure:
                            case DnssecStatus.Insecure:
                                break;

                            default:
                                if (additionalRecord.Type == DnsResourceRecordType.OPT)
                                    break;

                                continue; //skip record
                        }

                        switch (additionalRecord.Type)
                        {
                            case DnsResourceRecordType.A:
                            case DnsResourceRecordType.AAAA:
                            case DnsResourceRecordType.RRSIG:
                                if (foundNS)
                                {
                                    bool foundGlue = false;

                                    foreach (DnsResourceRecord nsRecord in response.Authority)
                                    {
                                        if ((nsRecord.Type == DnsResourceRecordType.NS) && additionalRecord.Name.Equals((nsRecord.RDATA as DnsNSRecordData)!.NameServer, StringComparison.OrdinalIgnoreCase))
                                        {
                                            foundGlue = true;
                                            break;
                                        }
                                    }

                                    if (!foundGlue)
                                        newAdditional.Add(additionalRecord);
                                }
                                else
                                {
                                    newAdditional.Add(additionalRecord);
                                }
                                break;

                            default:
                                newAdditional.Add(additionalRecord);
                                break;
                        }
                    }

                    additional = newAdditional;
                }

                return response.CloneInternal(authority: authority, additional: additional);
            }

            return response;
        }

        private static async Task<DnsDatagram> ResolveQueryAsync(DnsQuestionRecord question, Func<DnsQuestionRecord, Task<DnsDatagram?>> resolveAsync)
        {
            DnsDatagram? response = await resolveAsync(question);
            if (response is null)
                return new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.Refused, new DnsQuestionRecord[] { question });

            if (response.Answer.Count > 0)
            {
                DnsResourceRecord? lastRR = response.GetLastAnswerRecord();

                if ((lastRR!.Type != question.Type) && (lastRR.Type == DnsResourceRecordType.CNAME) && (question.Type != DnsResourceRecordType.ANY))
                {
                    List<DnsResourceRecord> newAnswer = new List<DnsResourceRecord>(response.Answer.Count + 4);
                    newAnswer.AddRange(response.Answer);

                    //copying NSEC/NSEC3 for for wildcard answers
                    List<DnsResourceRecord> newAuthority = new List<DnsResourceRecord>(2);

                    foreach (DnsResourceRecord record in response.Authority)
                    {
                        switch (record.Type)
                        {
                            case DnsResourceRecordType.NSEC:
                            case DnsResourceRecordType.NSEC3:
                                newAuthority.Add(record);
                                break;

                            case DnsResourceRecordType.RRSIG:
                                switch ((record.RDATA as DnsRRSIGRecordData)!.TypeCovered)
                                {
                                    case DnsResourceRecordType.NSEC:
                                    case DnsResourceRecordType.NSEC3:
                                        newAuthority.Add(record);
                                        break;
                                }
                                break;
                        }
                    }

                    DnsDatagram lastResponse = response;
                    DnsDatagram? newResponse = null;
                    bool cnameLoopDetected = false;
                    double responseRtt = 0.0;

                    if (response.Metadata is not null)
                        responseRtt = response.Metadata.RoundTripTime;

                    int queryCount = 0;
                    do
                    {
                        string cnameDomain = (lastRR.RDATA as DnsCNAMERecordData)!.Domain;
                        if (lastRR.Name.Equals(cnameDomain, StringComparison.OrdinalIgnoreCase))
                        {
                            cnameLoopDetected = true;
                            break; //loop detected
                        }

                        newResponse = await resolveAsync(new DnsQuestionRecord(cnameDomain, question.Type, question.Class));
                        if (newResponse is null)
                            break;

                        if (newResponse.Metadata is not null)
                            responseRtt += newResponse.Metadata.RoundTripTime;

                        //check last response
                        if (newResponse.Answer.Count == 0)
                            break; //cannot proceed to resolve further

                        lastRR = newResponse.GetLastAnswerRecord();
                        if (lastRR!.Type != DnsResourceRecordType.CNAME)
                        {
                            newAnswer.AddRange(newResponse.Answer);
                            break; //cname was resolved
                        }

                        foreach (DnsResourceRecord answerRecord in newAnswer)
                        {
                            if (answerRecord.Type != DnsResourceRecordType.CNAME)
                                continue;

                            if (answerRecord.RDATA.Equals(lastRR.RDATA))
                            {
                                cnameLoopDetected = true;
                                break;
                            }
                        }

                        if (cnameLoopDetected)
                            break; //loop detected

                        newAnswer.AddRange(newResponse.Answer);
                        lastResponse = newResponse;
                    }
                    while (++queryCount < MAX_CNAME_HOPS);

                    DnsResponseCode rcode;
                    IReadOnlyList<DnsResourceRecord> authority;
                    IReadOnlyList<DnsResourceRecord> additional;

                    if (newResponse is null)
                    {
                        rcode = DnsResponseCode.NoError;

                        if (newAuthority.Count == 0)
                        {
                            authority = lastResponse.Authority;
                        }
                        else
                        {
                            newAuthority.AddRange(lastResponse.Authority);
                            authority = newAuthority;
                        }

                        additional = lastResponse.Additional;
                    }
                    else
                    {
                        if (cnameLoopDetected || (queryCount >= MAX_CNAME_HOPS))
                            rcode = DnsResponseCode.ServerFailure;
                        else
                            rcode = newResponse.RCODE;

                        if (newAuthority.Count == 0)
                        {
                            authority = newResponse.Authority;
                        }
                        else
                        {
                            newAuthority.AddRange(newResponse.Authority);
                            authority = newAuthority;
                        }

                        additional = newResponse.Additional;
                    }

                    DnsDatagram finalResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, rcode, [question], newAnswer, authority, additional);
                    finalResponse.SetMetadata(null, responseRtt);

                    return finalResponse;
                }
            }

            return response;
        }

        protected virtual async Task<DnsDatagram> InternalResolveAsync(DnsDatagram request, Func<DnsDatagram, CancellationToken, Task<DnsDatagram>>? getValidatedResponseAsync = null, bool doNotReorderNameServers = false, ResolverContext? context = null, CancellationToken cancellationToken = default)
        {
            //get servers
            IReadOnlyList<NameServerAddress> servers;
            int concurrency;

            if (_servers.Count > _concurrency)
            {
                if (doNotReorderNameServers)
                    servers = _servers;
                else
                    servers = GetOrderedNameServersToPreferPerformance(_servers, false, _ipv6Mode);

                concurrency = _concurrency;
            }
            else
            {
                servers = _servers;
                concurrency = _servers.Count;
            }

            //init parameters
            object nextServerLock = new object();
            int nextServerIndex = 0;
            IDnsCache? nsResolveCache = null;

            NameServerAddress? GetNextServer()
            {
                lock (nextServerLock)
                {
                    if (nextServerIndex < servers.Count)
                        return servers[nextServerIndex++];

                    return null; //no next server available; stop thread
                }
            }

            async Task<DnsDatagram> DoResolveAsync(CancellationToken cancellationToken)
            {
                DnsDatagram asyncRequest = request.CloneQuestions(); //clone request (headers + question section) so that qname randomization does not pollute request question section and does not cause issue with parallel tasks
                DnsDatagram? lastResponse = null;
                Exception? lastException = null;

                while (true) //next server loop
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    NameServerAddress? server = GetNextServer();
                    if (server is null)
                    {
                        if (lastResponse is not null)
                            return lastResponse;

                        if (lastException is not null)
                            ExceptionDispatchInfo.Throw(lastException);

                        throw new DnsClientNoResponseException("DnsClient failed to resolve the request" + (asyncRequest.Question.Count > 0 ? " '" + asyncRequest.Question[0].ToString() + "'" : "") + ": no valid response from name servers [" + servers.Join() + "].");
                    }

                    NetProxy? proxy = _proxy;

                    if ((proxy is not null) && proxy.IsBypassed(server.EndPoint))
                        proxy = null;

                    if (proxy is null)
                    {
                        if (server.IsIPEndPointStale)
                        {
                            if (nsResolveCache is null)
                                nsResolveCache = _cache is null ? new DnsCache() : _cache;

                            //recursive resolve name server only when proxy is null else let proxy resolve it to allow using .onion or private domains
                            try
                            {
                                await server.RecursiveResolveIPAddressAsync(nsResolveCache, null, _ipv6Mode, _udpPayloadSize, _randomizeName, _retries, _timeout, concurrency, cancellationToken: cancellationToken);
                            }
                            catch (OperationCanceledException)
                            {
                                throw;
                            }
                            catch (Exception ex)
                            {
                                lastException = ex;
                                continue; //failed to resolve name server; try next server
                            }
                        }
                    }
                    else
                    {
                        //upgrade protocol to TCP when UDP is not supported by proxy and server is not bypassed
                        if ((server.Protocol == DnsTransportProtocol.Udp) && !await proxy.IsUdpAvailableAsync(cancellationToken))
                            server = server.Clone(DnsTransportProtocol.Tcp);
                    }

                    switch (server.Protocol)
                    {
                        case DnsTransportProtocol.Https:
                        case DnsTransportProtocol.Quic:
                            asyncRequest.SetIdentifier(0);
                            break;

                        default:
                            asyncRequest.SetRandomIdentifier();
                            break;
                    }

                    switch (server.Protocol)
                    {
                        case DnsTransportProtocol.Tls:
                        case DnsTransportProtocol.Https:
                        case DnsTransportProtocol.Quic:
                            if ((asyncRequest.OPCODE == DnsOpcode.StandardQuery) && (asyncRequest.Question.Count > 0) && (asyncRequest.Question[0].Type != DnsResourceRecordType.AXFR) && (asyncRequest.Question[0].Type != DnsResourceRecordType.IXFR) && !asyncRequest.IsSigned)
                                asyncRequest = asyncRequest.CloneWithEDnsPadding();

                            break;

                        default:
                            asyncRequest = asyncRequest.CloneWithoutEDnsOption(EDnsOptionCode.PADDING);
                            break;
                    }

                    DateTime startTime = DateTime.UtcNow;
                    DateTime successTime = default;

                    bool protocolWasSwitched = false;
                    try
                    {
                        bool retryRequest;
                        do //retry request loop
                        {
                            cancellationToken.ThrowIfCancellationRequested();

                            if ((context is not null) && (context.MaxOutboundRequests < 1))
                                throw new DnsClientResolverLimitReachedException("DnsClient failed to resolve the request" + (asyncRequest.Question.Count > 0 ? " '" + asyncRequest.Question[0].ToString() + "'" : "") + ": Resolver limit reached (MaxOutboundRequests).");

                            retryRequest = false;

                            if (server.Protocol == DnsTransportProtocol.Udp)
                            {
                                if ((asyncRequest.Question.Count > 0) && (asyncRequest.Question[0].Type == DnsResourceRecordType.AXFR))
                                {
                                    //use TCP for AXFR
                                    server = server.Clone(DnsTransportProtocol.Tcp);
                                }
                                else if (_randomizeName)
                                {
                                    foreach (DnsQuestionRecord question in asyncRequest.Question)
                                        question.RandomizeName();
                                }
                            }

                            //get connection
                            await using (DnsClientConnection connection = DnsClientConnection.GetConnection(server, proxy))
                            {
                                try
                                {
                                    if (context is not null)
                                        context.DecrementMaxOutboundRequests();

                                    DnsDatagram response = await connection.QueryAsync(asyncRequest, _timeout, _retries, cancellationToken);
                                    if (response.Truncation && (server.Protocol == DnsTransportProtocol.Udp)) //check TC only for UDP transports
                                    {
                                        server = server.Clone(DnsTransportProtocol.Tcp);

                                        if (_randomizeName)
                                        {
                                            foreach (DnsQuestionRecord question in asyncRequest.Question)
                                                question.NormalizeName();
                                        }

                                        if (response.Metadata is not null)
                                            server.Metadata.UpdateSuccess(response.Metadata.RoundTripTime);

                                        retryRequest = true;
                                        protocolWasSwitched = true;
                                    }
                                    else
                                    {
                                        if (response.ParsingException is not null)
                                        {
                                            if ((asyncRequest.EDNS is not null) && !_dnssecValidation)
                                            {
                                                //disable EDNS and retry the request
                                                asyncRequest = asyncRequest.CloneWithoutEDns();
                                                retryRequest = true;
                                            }

                                            server.Metadata.UpdateFailure(_timeout * _retries);
                                            lastException = response.ParsingException;
                                        }
                                        else
                                        {
                                            EDnsClientSubnetOptionData? requestECS = request.GetEDnsClientSubnetOption();
                                            if (requestECS is not null)
                                            {
                                                EDnsClientSubnetOptionData? responseECS = response.GetEDnsClientSubnetOption();
                                                if (responseECS is null)
                                                {
                                                    // If no ECS option is contained in the response, the Intermediate
                                                    // Nameserver SHOULD treat this as being equivalent to having received a
                                                    // SCOPE PREFIX-LENGTH of 0, which is an answer suitable for all client
                                                    // addresses.
                                                    response.SetShadowEDnsClientSubnetOption(requestECS);
                                                }
                                            }

                                            if (getValidatedResponseAsync is not null)
                                                response = await getValidatedResponseAsync(response, cancellationToken);

                                            switch (response.RCODE)
                                            {
                                                case DnsResponseCode.NoError:
                                                case DnsResponseCode.YXDomain:
                                                    successTime = DateTime.UtcNow;

                                                    if (response.Metadata is not null)
                                                        server.Metadata.UpdateSuccess(response.Metadata.RoundTripTime);

                                                    response.SetIdentifier(request.Identifier);
                                                    return response;

                                                case DnsResponseCode.NxDomain:
                                                    successTime = DateTime.UtcNow;

                                                    if (response.Metadata is not null)
                                                        server.Metadata.UpdateSuccess(response.Metadata.RoundTripTime);

                                                    response.SetIdentifier(request.Identifier);

                                                    //check for quad9 blocking signal
                                                    if (request.RecursionDesired && !response.RecursionAvailable && !response.AuthoritativeAnswer)
                                                        response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.BlockedByUpstreamDnsServer, response.Question[0].Name.ToLowerInvariant() + " was blocked by " + ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "upstream server" : response.Metadata.NameServer.ToString()));

                                                    return response;

                                                case DnsResponseCode.FormatError:
                                                    if ((asyncRequest.EDNS is not null) && !_dnssecValidation)
                                                    {
                                                        //disable EDNS and retry the request
                                                        asyncRequest = asyncRequest.CloneWithoutEDns();

                                                        server.Metadata.UpdateFailure(_timeout);
                                                        retryRequest = true;
                                                        protocolWasSwitched = false;
                                                    }
                                                    else
                                                    {
                                                        server.Metadata.UpdateFailure(_timeout * _retries);
                                                        response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "name server" : response.Metadata.NameServer.ToString()) + " returned RCODE=" + response.RCODE.ToString() + " for " + request.Question[0].ToString());

                                                        if (lastResponse is not null)
                                                            response.AddDnsClientExtendedErrorsFrom(lastResponse);

                                                        lastResponse = response;
                                                    }
                                                    break;

                                                case DnsResponseCode.Refused:
                                                    EDnsClientSubnetOptionData? asyncRequestECS = asyncRequest.GetEDnsClientSubnetOption(true);
                                                    if (asyncRequestECS is not null)
                                                    {
                                                        //If a REFUSED response is received from an Authoritative Nameserver,
                                                        //an ECS-aware resolver MUST retry the query without ECS to distinguish
                                                        //the response from one where the Authoritative Nameserver is not
                                                        //responsible for the name, which is a common convention for the
                                                        //REFUSED status. Similarly, a client of a Recursive Resolver SHOULD
                                                        //retry after receiving a REFUSED response because it is not
                                                        //sufficiently clear whether the REFUSED response was because of the
                                                        //ECS option or some other reason.
                                                        asyncRequest = asyncRequest.CloneWithoutEDnsOption(EDnsOptionCode.EDNS_CLIENT_SUBNET);

                                                        server.Metadata.UpdateFailure(_timeout);
                                                        retryRequest = true;
                                                        protocolWasSwitched = false;
                                                    }
                                                    else
                                                    {
                                                        server.Metadata.UpdateFailure(_timeout * _retries);
                                                        response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "name server" : response.Metadata.NameServer.ToString()) + " returned RCODE=" + response.RCODE.ToString() + " for " + request.Question[0].ToString());

                                                        if (lastResponse is not null)
                                                            response.AddDnsClientExtendedErrorsFrom(lastResponse);

                                                        lastResponse = response;
                                                    }
                                                    break;

                                                default:
                                                    server.Metadata.UpdateFailure(_timeout * _retries);
                                                    response.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, ((response.Metadata is null) || (response.Metadata.NameServer is null) ? "name server" : response.Metadata.NameServer.ToString()) + " returned RCODE=" + response.RCODE.ToString() + " for " + request.Question[0].ToString());

                                                    if (lastResponse is not null)
                                                        response.AddDnsClientExtendedErrorsFrom(lastResponse);

                                                    lastResponse = response;
                                                    break;
                                            }
                                        }
                                    }
                                }
                                catch (SocketException ex)
                                {
                                    switch (ex.SocketErrorCode)
                                    {
                                        case SocketError.MessageSize:
                                            if (server.Protocol == DnsTransportProtocol.Udp)
                                            {
                                                //unexpected large UDP response was received; switch protocols
                                                server = server.Clone(DnsTransportProtocol.Tcp);

                                                if (_randomizeName)
                                                {
                                                    foreach (DnsQuestionRecord question in asyncRequest.Question)
                                                        question.NormalizeName();
                                                }

                                                server.Metadata.UpdateFailure(_timeout);
                                                lastException = ex;
                                                retryRequest = true;
                                                protocolWasSwitched = true;
                                            }
                                            else
                                            {
                                                throw;
                                            }

                                            break;

                                        default:
                                            throw;
                                    }
                                }
                                catch (DnsClientNoResponseException ex)
                                {
                                    //request timed out
                                    if ((server.Protocol == DnsTransportProtocol.Udp) && (asyncRequest.EDNS is not null) && !_dnssecValidation)
                                    {
                                        //EDNS udp request timed out; disable EDNS and retry the request
                                        asyncRequest = asyncRequest.CloneWithoutEDns();

                                        server.Metadata.UpdateFailure(_timeout);
                                        lastException = ex;
                                        retryRequest = true;
                                        protocolWasSwitched = false;
                                    }
                                    else
                                    {
                                        throw;
                                    }
                                }
                                catch (DnsClientResponseDnssecValidationException)
                                {
                                    throw;
                                }
                                catch (DnsClientResponseValidationException ex)
                                {
                                    if (server.Protocol == DnsTransportProtocol.Udp)
                                    {
                                        //TCP fallback mechanism to use for any response validation failures
                                        server = server.Clone(DnsTransportProtocol.Tcp);

                                        if (_randomizeName)
                                        {
                                            foreach (DnsQuestionRecord question in asyncRequest.Question)
                                                question.NormalizeName();
                                        }

                                        server.Metadata.UpdateFailure(_timeout);
                                        lastException = ex;
                                        retryRequest = true;
                                        protocolWasSwitched = true;
                                    }
                                    else
                                    {
                                        throw;
                                    }
                                }
                            }
                        }
                        while (retryRequest); //retry request loop
                    }
                    catch (OperationCanceledException)
                    {
                        //task was canceled
                        double timeTaken;

                        if (successTime == default)
                        {
                            //no successful response resolved from any server
                            timeTaken = (DateTime.UtcNow - startTime).TotalMilliseconds;
                        }
                        else
                        {
                            //response successfully resolved via another server
                            timeTaken = (successTime - startTime).TotalMilliseconds;
                        }

                        double maxWaitTime = _timeout * _retries;

                        if (maxWaitTime > timeTaken)
                        {
                            double mean = timeTaken + ((maxWaitTime - timeTaken) / 2);
                            server.Metadata.UpdateFailure(mean);
                        }
                        else
                        {
                            //resolver thread pool overload probably caused too much time to process response/raise OperationCanceledException
                            server.Metadata.UpdateFailure(maxWaitTime);
                        }

                        throw;
                    }
                    catch (DnsClientNoResponseException ex)
                    {
                        //request timed out
                        server.Metadata.UpdateFailure(_timeout * _retries);
                        lastException = ex;
                    }
                    catch (DnsClientResponseValidationException ex)
                    {
                        //response validation failed or DNSSEC validation failed
                        server.Metadata.UpdateFailure(_timeout * _retries);
                        lastException = ex;
                    }
                    catch (DnsClientResponseNotPreferredException ex)
                    {
                        //set unpreferred response as last exception and try next name server for better response
                        server.Metadata.UpdateFailure(_timeout);
                        lastException = ex;
                    }
                    catch (Exception ex)
                    {
                        server.Metadata.UpdateFailure(_timeout * _retries);

                        if (protocolWasSwitched && (lastException is DnsClientResponseValidationException) && (ex is SocketException))
                        {
                            //keep previous last exception to allow recursive resolver distinguish exception for qname minimization to work
                        }
                        else
                        {
                            lastException = ex;
                        }
                    }
                }
            }

            if (concurrency > 1)
            {
                using (CancellationTokenSource cancellationTokenSource = new CancellationTokenSource())
                {
                    await using (CancellationTokenRegistration ctr = cancellationToken.Register(cancellationTokenSource.Cancel))
                    {
                        CancellationToken currentCancellationToken = cancellationTokenSource.Token;
                        List<Task> tasks = new List<Task>(concurrency + 1);

                        //start worker tasks
                        for (int i = 0; i < concurrency; i++)
                            tasks.Add(Task.Factory.StartNew(delegate () { return DoResolveAsync(currentCancellationToken); }, CancellationToken.None, TaskCreationOptions.DenyChildAttach, TaskScheduler.Current).Unwrap());

                        //add delay task
                        Task delayTask = Task.Delay(_timeout * _retries * (int)Math.Ceiling((double)servers.Count / concurrency) * 2, currentCancellationToken); //doubling the actual timeout since the DNS client retries without EDNS on timeout when no DNSSEC validation and does extra DNSKEY requests with DNSSEC validation
                        tasks.Add(delayTask);

                        //wait for first positive response, or for all tasks to fault, or timeout
                        DnsDatagram? lastResponse = null;
                        Exception? lastException = null;

                        while (true)
                        {
                            Task completedTask = await Task.WhenAny(tasks);

                            if (completedTask == delayTask)
                            {
                                cancellationTokenSource.Cancel(); //to stop resolver tasks

                                if (lastResponse is not null)
                                    return lastResponse; //return last response since it was returned by a task that ran to completion

                                if (lastException is DnsClientResponseNotPreferredException ex)
                                    return ex.Response; //return last unpreferred response

                                if (lastException is not null)
                                    ExceptionDispatchInfo.Throw(lastException);

                                throw new DnsClientNoResponseException("DnsClient failed to resolve the request" + (request.Question.Count > 0 ? " '" + request.Question[0].ToString() + "'" : "") + ": request timed out for name servers [" + servers.Join() + "].");
                            }

                            if (completedTask.Status == TaskStatus.RanToCompletion)
                            {
                                //resolver task complete
                                DnsDatagram response = await (completedTask as Task<DnsDatagram>)!; //await to get response

                                switch (response.RCODE)
                                {
                                    case DnsResponseCode.NoError:
                                    case DnsResponseCode.NxDomain:
                                    case DnsResponseCode.YXDomain:
                                        cancellationTokenSource.Cancel(); //to stop delay and other resolver tasks
                                        return response;

                                    default:
                                        //copy EDE from last response
                                        if (lastResponse is not null)
                                            response.AddDnsClientExtendedErrorsFrom(lastResponse);

                                        //keep response
                                        lastResponse = response;
                                        break;
                                }
                            }

                            if (tasks.Count == 2)
                            {
                                //this is the last resolver task
                                cancellationTokenSource.Cancel(); //to stop delay task

                                if (lastResponse is not null)
                                    return lastResponse; //return last response since it was returned by a task that ran to completion

                                if (completedTask.Exception?.InnerException is DnsClientResponseNotPreferredException ex1)
                                    return ex1.Response; //return current unpreferred response

                                if (lastException is DnsClientResponseNotPreferredException ex2)
                                    return ex2.Response; //return last unpreferred response

                                return await (completedTask as Task<DnsDatagram>)!; //await throw error
                            }

                            tasks.Remove(completedTask);
                            lastException = completedTask.Exception?.InnerException;
                        }
                    }
                }
            }
            else
            {
                try
                {
                    return await DoResolveAsync(cancellationToken);
                }
                catch (DnsClientResponseNotPreferredException ex)
                {
                    return ex.Response; //return unpreferred response
                }
            }
        }

        private async Task<DnsDatagram> InternalNoDnssecResolveAsync(DnsDatagram request, CancellationToken cancellationToken = default)
        {
            if ((_conditionalForwardingZoneCut is not null) && (request.Question.Count == 1))
            {
                DnsQuestionRecord question = request.Question[0];

                if (!question.Name.Equals(_conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase) && !question.Name.EndsWith("." + _conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase))
                    return new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.Refused, new DnsQuestionRecord[] { question });
            }

            DnsDatagram response = await InternalResolveAsync(request, cancellationToken: cancellationToken);

            if (_conditionalForwardingZoneCut is not null)
            {
                response = SanitizeResponseAnswerForZoneCut(response, _conditionalForwardingZoneCut); //keep answers that match qname and within given zone cut; sanitize answer section for zone cut before qname check since zone cut process can leave stray CNAME which can cause cname loop issue
                response = SanitizeResponseAnswerForQName(response); //sanitize answer section for qname only after zone cut check

                //check if answer contains CNAME under the zone cut
                foreach (DnsResourceRecord answer in response.Answer)
                {
                    if ((answer.Type == DnsResourceRecordType.CNAME) && (answer.Name.Equals(_conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase) || answer.Name.EndsWith("." + _conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase)))
                    {
                        //remove any SOA in authority to avoid caching this response as NODATA/NXDOMAIN and allow the CNAME to be separately resolved by the DNS server
                        response = SanitizeResponseAuthorityForZoneCut(response, _conditionalForwardingZoneCut); //keep authority section within zone cut
                        break;
                    }
                }

                response = SanitizeResponseAdditionalForZoneCut(response, _conditionalForwardingZoneCut); //keep additional section within zone cut
            }
            else
            {
                //sanitize response
                response = SanitizeResponseAnswerForQName(response);
            }

            //dnssec validation is disabled
            response.SetDnssecStatusForAllRecords(DnssecStatus.Disabled);

            return response;
        }

        private async Task<DnsDatagram> InternalDnssecResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
        {
            if ((_conditionalForwardingZoneCut is not null) && !question.Name.Equals(_conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase) && !question.Name.EndsWith("." + _conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase))
                return new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, true, true, false, false, DnsResponseCode.Refused, [question]);

            IDnsCache cache;

            if (_cache is null)
                cache = new DnsCache();
            else
                cache = _cache;

            List<EDnsOption> options = [];

            if (!_advancedForwardingClientSubnet && (_eDnsClientSubnet is not null))
                options.Add(EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(_eDnsClientSubnet));

            if (_nameServerIdentifier)
                options.Add(new EDnsOption(EDnsOptionCode.NSID, new EDnsNsidOptionData()));

            DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, true, DnsResponseCode.NoError, [question], null, null, null, _udpPayloadSize, EDnsHeaderFlags.DNSSEC_OK, options);
            if (_advancedForwardingClientSubnet)
            {
                if (_eDnsClientSubnet is null)
                    throw new InvalidOperationException();

                request.SetShadowEDnsClientSubnetOption(_eDnsClientSubnet, true);
            }

            bool dnssecRRSigMissingRetry = false; //retry mechanism for RRSIG missing case

            while (true)
            {
                try
                {
                    return await InternalResolveAsync(request, async delegate (DnsDatagram response, CancellationToken cancellationToken1)
                    {
                        if (_conditionalForwardingZoneCut is not null)
                        {
                            response = SanitizeResponseAnswerForZoneCut(response, _conditionalForwardingZoneCut); //keep answers that match qname and within given zone cut; sanitize answer section for zone cut before qname check since zone cut process can leave stray CNAME which can cause cname loop issue
                            response = SanitizeResponseAnswerForQName(response); //sanitize answer section for qname only after zone cut check

                            //check if answer contains CNAME under the zone cut
                            foreach (DnsResourceRecord answer in response.Answer)
                            {
                                if ((answer.Type == DnsResourceRecordType.CNAME) && (answer.Name.Equals(_conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase) || answer.Name.EndsWith("." + _conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase)))
                                {
                                    //remove any SOA in authority to avoid caching this response as NODATA/NXDOMAIN and allow the CNAME to be separately resolved by the DNS server
                                    response = SanitizeResponseAuthorityForZoneCut(response, _conditionalForwardingZoneCut); //keep authority section within zone cut
                                    break;
                                }
                            }

                            response = SanitizeResponseAdditionalForZoneCut(response, _conditionalForwardingZoneCut); //keep additional section within zone cut
                        }
                        else
                        {
                            //sanitize response
                            response = SanitizeResponseAnswerForQName(response);
                        }

                        //dnssec validate response
                        try
                        {
                            await DnssecValidateResponseAsync(response, GetTrustAnchorsFor(response), this, cache, _udpPayloadSize, null, cancellationToken1);
                        }
                        catch (DnsClientResponseDnssecValidationException ex)
                        {
                            if ((ex.Response.Question.Count > 0) && ex.Response.Question[0].Equals(question))
                                throw; //validation failure for same question; throw same exception

                            //validation failure for a different question; preserve current response in new exception
                            response.AddDnsClientExtendedErrorsFrom(ex.Response);
                            throw new DnsClientResponseDnssecValidationException(ex.Message, response, ex);
                        }

                        //sanitize response after DNSSEC validation
                        response = SanitizeResponseAfterDnssecValidation(response);

                        return response;
                    }, false, null, cancellationToken);
                }
                catch (DnsClientResponseDnssecValidationException ex)
                {
                    if (!dnssecRRSigMissingRetry)
                    {
                        if (ex.Response is not null)
                        {
                            foreach (EDnsExtendedDnsErrorOptionData eDnsError in ex.Response.DnsClientExtendedErrors)
                            {
                                if (eDnsError.InfoCode == EDnsExtendedDnsErrorCode.RRSIGsMissing)
                                {
                                    dnssecRRSigMissingRetry = true;
                                    break;
                                }
                            }

                            if (dnssecRRSigMissingRetry)
                                continue; //retry once
                        }
                    }

                    throw;
                }
            }
        }

        private Dictionary<string, IReadOnlyList<DnsResourceRecord>>? GetApplicableMldsaTrustAnchors(DnsDatagram response)
        {
            if (_trustAnchors is null || _trustAnchors.Count == 0)
                return null;

            Dictionary<string, IReadOnlyList<DnsResourceRecord>>? anchors = null;

            void AddAnchor(string? domain, DnsClass @class)
            {
                string? closest = null;
                IReadOnlyList<DnsResourceRecord>? closestRecords = null;
                foreach (KeyValuePair<string, IReadOnlyList<DnsResourceRecord>> entry in _trustAnchors)
                {
                    if (IsWithinZone(domain, entry.Key) && ((closest is null) || (entry.Key.Length > closest.Length)) && IsMldsaRequired(entry.Value, entry.Key, @class))
                    {
                        closest = entry.Key;
                        closestRecords = entry.Value;
                    }
                }

                if (closest is not null)
                {
                    anchors ??= new Dictionary<string, IReadOnlyList<DnsResourceRecord>>(StringComparer.OrdinalIgnoreCase);
                    anchors.TryAdd(closest, closestRecords!);
                }
            }

            DnsQuestionRecord question = response.Question[0];
            //A DS query at an anchored apex still belongs to the parent. NSEC side depends on the record bitmap.
            if (question.Type != DnsResourceRecordType.NSEC)
                AddAnchor(question.Type == DnsResourceRecordType.DS ? DnsCache.GetParentZone(question.Name, true) : question.Name, question.Class);

            for (int sectionIndex = 0; sectionIndex < 2; sectionIndex++)
            {
                IReadOnlyList<DnsResourceRecord> section = sectionIndex == 0 ? response.Answer : response.Authority;
                for (int recordIndex = 0; recordIndex < section.Count; recordIndex++)
                {
                    DnsResourceRecord record = section[recordIndex];
                    if ((record.Type == DnsResourceRecordType.RRSIG) || (record.Type == DnsResourceRecordType.OPT) || ((section == response.Authority) && (record.Type == DnsResourceRecordType.NS) && (response.Answer.Count == 0)))
                        continue;

                    AddAnchor(GetAuthorityLookupName(record), record.Class);
                }
            }

            return anchors;
        }

        private IReadOnlyList<DnsResourceRecord> GetTrustAnchorsFor(DnsDatagram response)
        {
            if (_trustAnchors is null)
                return ROOT_TRUST_ANCHORS;

            //An explicitly configured ML-DSA anchor is a mandatory local trust boundary.
            //Choose it independently of the unverified response signers (RFC 6840 section 5.10).
            Dictionary<string, IReadOnlyList<DnsResourceRecord>>? anchors = GetApplicableMldsaTrustAnchors(response);
            if (anchors is not null)
            {
                foreach (IReadOnlyList<DnsResourceRecord> anchor in anchors.Values)
                    return anchor;
            }

            IReadOnlyCollection<string> signersNames = FindSignersNames(response);
            List<DnsResourceRecord> selectedTrustAnchors = new List<DnsResourceRecord>();

            foreach (string signersName in signersNames)
            {
                string? domain = signersName;

                while (domain is not null)
                {
                    if (_trustAnchors.TryGetValue(domain, out IReadOnlyList<DnsResourceRecord>? dsRecords))
                    {
                        foreach (DnsResourceRecord dsRecord in dsRecords)
                        {
                            if (!selectedTrustAnchors.Contains(dsRecord))
                                selectedTrustAnchors.Add(dsRecord);
                        }

                        break;
                    }

                    domain = DnsCache.GetParentZone(domain);
                }
            }

            if (selectedTrustAnchors.Count > 0)
                return selectedTrustAnchors;

            return ROOT_TRUST_ANCHORS;
        }

        private async Task<DnsDatagram> InternalCachedResolveQueryAsync(DnsQuestionRecord question, IDnsCache cache, CancellationToken cancellationToken)
        {
            return await ResolveQueryAsync(question, async delegate (DnsQuestionRecord q)
            {
                if ((_conditionalForwardingZoneCut is not null) && !q.Name.Equals(_conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase) && !q.Name.EndsWith("." + _conditionalForwardingZoneCut, StringComparison.OrdinalIgnoreCase))
                    return null;

                List<EDnsOption> options = [];

                if (!_dnssecValidation)
                {
                    if (!_advancedForwardingClientSubnet && (_eDnsClientSubnet is not null))
                        options.Add(EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(_eDnsClientSubnet));

                    if (_nameServerIdentifier)
                        options.Add(new EDnsOption(EDnsOptionCode.NSID, new EDnsNsidOptionData()));
                }

                DnsDatagram newRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, _dnssecValidation, DnsResponseCode.NoError, new DnsQuestionRecord[] { q }, null, null, null, _udpPayloadSize, _dnssecValidation ? EDnsHeaderFlags.DNSSEC_OK : EDnsHeaderFlags.None, options);
                NetworkAddress? shadowClientSubnet = null;
                if (_advancedForwardingClientSubnet)
                {
                    shadowClientSubnet = _eDnsClientSubnet ?? throw new InvalidOperationException();
                    newRequest.SetShadowEDnsClientSubnetOption(shadowClientSubnet, true);
                }

                DnsDatagram? cacheResponse = await QueryCacheAsync(cache, newRequest);
                if (cacheResponse is not null)
                {
                    if (!_dnssecValidation || (GetApplicableMldsaTrustAnchors(cacheResponse) is null))
                        return cacheResponse;

                    //Use the checking-enabled cache view to preserve cached validation failures.
                    DnsDatagram checkedRequest = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false,
                        DnsResponseCode.NoError, [q], null, null, null, _udpPayloadSize, EDnsHeaderFlags.DNSSEC_OK,
                        options);
                    if (shadowClientSubnet is not null)
                        checkedRequest.SetShadowEDnsClientSubnetOption(shadowClientSubnet, true);

                    cacheResponse = await QueryCacheAsync(cache, checkedRequest);
                    if (cacheResponse is not null)
                    {
                        if ((cacheResponse.RCODE != DnsResponseCode.NoError) && (cacheResponse.RCODE != DnsResponseCode.NxDomain))
                            return cacheResponse;

                        //Revalidate isolated record state under the current anchors; keep the original TTLs.
                        DnsDatagram candidate = new DnsDatagram(cacheResponse.Identifier, true, cacheResponse.OPCODE,
                            cacheResponse.AuthoritativeAnswer, cacheResponse.Truncation, cacheResponse.RecursionDesired,
                            cacheResponse.RecursionAvailable, false, cacheResponse.CheckingDisabled, cacheResponse.RCODE,
                            cacheResponse.Question, CloneRecordsForValidation(cacheResponse.Answer),
                            CloneRecordsForValidation(cacheResponse.Authority), CloneRecordsForValidation(cacheResponse.Additional));
                        try
                        {
                            await DnssecValidateResponseAsync(candidate, GetTrustAnchorsFor(candidate), this, cache, _udpPayloadSize, new ResolverContext(), cancellationToken);
                            return SanitizeResponseAfterDnssecValidation(candidate);
                        }
                        catch (DnsClientResponseDnssecValidationException)
                        {
                            //Insufficient cached evidence; continue with normal resolution.
                        }
                    }
                }

                try
                {
                    DnsDatagram newResponse;

                    if (_dnssecValidation)
                        newResponse = await InternalDnssecResolveAsync(q, cancellationToken);
                    else
                        newResponse = await InternalNoDnssecResolveAsync(newRequest, cancellationToken);

                    //removing NS records from authority section and glue records to prevent them from being cached as referrer when answer section is empty
                    newResponse = GetMinimalResponseWithoutNSAndGlue(newResponse);

                    cache.CacheResponse(newResponse);

                    return newResponse;
                }
                catch (OperationCanceledException)
                {
                    //catch to prevent caching failure record
                    throw;
                }
                catch (Exception ex)
                {
                    if (ex is DnsClientResponseDnssecValidationException ex2)
                    {
                        //cached as bad cache
                        cache.CacheResponse(ex2.Response, true);
                    }
                    else if (ex is DnsClientNoResponseException)
                    {
                        //cache as failure
                        DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, new DnsQuestionRecord[] { q });

                        if (ex.InnerException is SocketException ex3)
                        {
                            if (ex3.SocketErrorCode == SocketError.TimedOut)
                                failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Request timed out for " + q.ToString());
                            else
                                failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NetworkError, "Socket error for " + q.ToString() + ": " + ex3.SocketErrorCode.ToString());
                        }
                        else
                        {
                            failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, "No valid response from name servers for " + q.ToString());
                        }

                        if (_eDnsClientSubnet is not null)
                            failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(_eDnsClientSubnet.PrefixLength, _eDnsClientSubnet.PrefixLength, _eDnsClientSubnet.Address));

                        cache.CacheResponse(failureResponse);
                    }
                    else if (ex is SocketException ex4)
                    {
                        //cache as failure
                        DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, new DnsQuestionRecord[] { q });

                        if (ex4.SocketErrorCode == SocketError.TimedOut)
                            failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Request timed out for " + q.ToString());
                        else
                            failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NetworkError, "Socket error for " + q.ToString() + ": " + ex4.SocketErrorCode.ToString());

                        if (_eDnsClientSubnet is not null)
                            failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(_eDnsClientSubnet.PrefixLength, _eDnsClientSubnet.PrefixLength, _eDnsClientSubnet.Address));

                        cache.CacheResponse(failureResponse);
                    }
                    else if (ex is IOException ex5)
                    {
                        //cache as failure
                        DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, new DnsQuestionRecord[] { q });

                        if (ex5.InnerException is SocketException ex4a)
                        {
                            if (ex4a.SocketErrorCode == SocketError.TimedOut)
                                failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NoReachableAuthority, "Request timed out for " + q.ToString());
                            else
                                failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NetworkError, "Socket error for " + q.ToString() + ": " + ex4a.SocketErrorCode.ToString());
                        }
                        else
                        {
                            failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.NetworkError, "IO error for " + q.ToString() + ": " + ex5.Message);
                        }

                        if (_eDnsClientSubnet is not null)
                            failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(_eDnsClientSubnet.PrefixLength, _eDnsClientSubnet.PrefixLength, _eDnsClientSubnet.Address));

                        cache.CacheResponse(failureResponse);
                    }
                    else
                    {
                        //cache as failure
                        DnsDatagram failureResponse = new DnsDatagram(0, true, DnsOpcode.StandardQuery, false, false, false, false, false, false, DnsResponseCode.ServerFailure, new DnsQuestionRecord[] { q });
                        failureResponse.AddDnsClientExtendedError(EDnsExtendedDnsErrorCode.Other, "Resolver exception for " + q.ToString() + ": " + ex.Message);

                        if (_eDnsClientSubnet is not null)
                            failureResponse.SetShadowEDnsClientSubnetOption(new EDnsClientSubnetOptionData(_eDnsClientSubnet.PrefixLength, _eDnsClientSubnet.PrefixLength, _eDnsClientSubnet.Address));

                        cache.CacheResponse(failureResponse);
                    }

                    throw;
                }
            });
        }

        private static async Task<DnsDatagram?> QueryCacheAsync(IDnsCache cache, DnsDatagram request)
        {
            DnsDatagram? cacheResponse = await cache.QueryAsync(request);
            if (cacheResponse is not null)
            {
                if ((cacheResponse.RCODE != DnsResponseCode.NoError) || (cacheResponse.Answer.Count > 0) || (cacheResponse.Authority.Count == 0) || cacheResponse.IsFirstAuthoritySOA())
                    return cacheResponse;
            }

            return null;
        }

        #endregion

        #region public

        public Task<DnsDatagram> RawResolveAsync(DnsDatagram request, CancellationToken cancellationToken = default)
        {
            return InternalResolveAsync(request, cancellationToken: cancellationToken);
        }

        public async Task<DnsDatagram> TsigResolveAsync(DnsDatagram request, TsigKey key, ushort fudge = 300, CancellationToken cancellationToken = default)
        {
            if (request.Identifier == 0)
                request.SetRandomIdentifier();

            DnsDatagram signedRequest = request.SignRequest(key, fudge);

            return await InternalResolveAsync(signedRequest, delegate (DnsDatagram signedResponse, CancellationToken cancellationToken1)
            {
                if (!signedResponse.VerifySignedResponse(signedRequest, key, out DnsDatagram? unsignedResponse, out bool requestFailed, out DnsResponseCode rCode, out DnsTsigError error, out string? errorMessage))
                {
                    if (requestFailed)
                        throw new DnsClientTsigRequestFailedException(rCode, error, "TSIG Request failed (Server RCODE=" + rCode.ToString() + ", Server TSIG Error=" + error.ToString() + ").");
                    else
                        throw new DnsClientTsigResponseVerificationException(rCode, error, "Response failed TSIG signature verification (Client RCODE=" + rCode.ToString() + "; Client TSIG Error=" + error.ToString() + (string.IsNullOrEmpty(errorMessage) ? "" : "; Client Error Mesage: " + errorMessage) + ").");
                }

                return Task.FromResult(unsignedResponse);
            }, false, null, cancellationToken);
        }

        public Task<DnsDatagram> TsigResolveAsync(DnsQuestionRecord question, TsigKey key, ushort fudge = 300, CancellationToken cancellationToken = default)
        {
            List<EDnsOption> options = [];

            if (!_advancedForwardingClientSubnet && (_eDnsClientSubnet is not null))
                options.Add(EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(_eDnsClientSubnet));

            if (_nameServerIdentifier)
                options.Add(new EDnsOption(EDnsOptionCode.NSID, new EDnsNsidOptionData()));

            DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, new DnsQuestionRecord[] { question }, null, null, null, _udpPayloadSize, EDnsHeaderFlags.None, options);
            if (_advancedForwardingClientSubnet)
            {
                if (_eDnsClientSubnet is null)
                    throw new InvalidOperationException();

                request.SetShadowEDnsClientSubnetOption(_eDnsClientSubnet, true);
            }

            return TsigResolveAsync(request, key, fudge, cancellationToken);
        }

        public Task<DnsDatagram> TsigResolveAsync(string domain, DnsResourceRecordType type, TsigKey key, ushort fudge = 300, CancellationToken cancellationToken = default)
        {
            if ((type == DnsResourceRecordType.PTR) && IPAddress.TryParse(domain, out IPAddress? address))
                return TsigResolveAsync(new DnsQuestionRecord(address, DnsClass.IN), key, fudge, cancellationToken);
            else
                return TsigResolveAsync(new DnsQuestionRecord(domain, type, DnsClass.IN), key, fudge, cancellationToken);
        }

        public Task<DnsDatagram> ResolveAsync(DnsQuestionRecord question, CancellationToken cancellationToken = default)
        {
            if (_cache is IDnsCache cache)
                return InternalCachedResolveQueryAsync(question, cache, cancellationToken);

            if (_dnssecValidation)
                return InternalDnssecResolveAsync(question, cancellationToken);

            List<EDnsOption> options = [];

            if (!_advancedForwardingClientSubnet && (_eDnsClientSubnet is not null))
                options.Add(EDnsClientSubnetOptionData.GetEDnsClientSubnetOption(_eDnsClientSubnet));

            if (_nameServerIdentifier)
                options.Add(new EDnsOption(EDnsOptionCode.NSID, new EDnsNsidOptionData()));

            DnsDatagram request = new DnsDatagram(0, false, DnsOpcode.StandardQuery, false, false, true, false, false, false, DnsResponseCode.NoError, new DnsQuestionRecord[] { question }, null, null, null, _udpPayloadSize, EDnsHeaderFlags.None, options);
            if (_advancedForwardingClientSubnet)
            {
                if (_eDnsClientSubnet is null)
                    throw new InvalidOperationException();

                request.SetShadowEDnsClientSubnetOption(_eDnsClientSubnet, true);
            }

            return InternalNoDnssecResolveAsync(request, cancellationToken);
        }

        public Task<DnsDatagram> ResolveAsync(string domain, DnsResourceRecordType type, CancellationToken cancellationToken = default)
        {
            if ((type == DnsResourceRecordType.PTR) && IPAddress.TryParse(domain, out IPAddress? address))
                return ResolveAsync(new DnsQuestionRecord(address, DnsClass.IN), cancellationToken);
            else
                return ResolveAsync(new DnsQuestionRecord(domain, type, DnsClass.IN), cancellationToken);
        }

        public Task<IReadOnlyList<string>> ResolveMXAsync(string domain, bool resolveIP = false, IPv6Mode ipv6Mode = IPv6Mode.Disabled, CancellationToken cancellationToken = default)
        {
            return ResolveMXAsync(this, domain, resolveIP, ipv6Mode, cancellationToken);
        }

        public async Task<IReadOnlyList<string>> ResolvePTRAsync(IPAddress ip, CancellationToken cancellationToken = default)
        {
            return ParseResponsePTR(await ResolveAsync(new DnsQuestionRecord(ip, DnsClass.IN), cancellationToken));
        }

        public async Task<IReadOnlyList<string>> ResolveTXTAsync(string domain, CancellationToken cancellationToken = default)
        {
            return ParseResponseTXT(await ResolveAsync(new DnsQuestionRecord(domain, DnsResourceRecordType.TXT, DnsClass.IN), cancellationToken));
        }

        public Task<IReadOnlyList<IPAddress>> ResolveIPAsync(string domain, IPv6Mode ipv6Mode = IPv6Mode.Disabled, CancellationToken cancellationToken = default)
        {
            return ResolveIPAsync(this, domain, ipv6Mode, cancellationToken);
        }

        public void AddTrustAnchor(string domain, DnsDSRecordData dsRecord)
        {
            if (_trustAnchors is null)
                _trustAnchors = new Dictionary<string, IReadOnlyList<DnsResourceRecord>>();

            DnsResourceRecord dsRR = new DnsResourceRecord(domain, DnsResourceRecordType.DS, DnsClass.IN, 0, dsRecord);

            if (_trustAnchors.TryGetValue(domain, out IReadOnlyList<DnsResourceRecord>? existingRecords))
                _trustAnchors[domain] = [.. existingRecords, dsRR];
            else
                _trustAnchors.Add(domain, [dsRR]);
        }

        public void AddTrustAnchor(string domain, ushort keyTag, DnssecAlgorithm algorithm, DnssecDigestType digestType, byte[] digest)
        {
            AddTrustAnchor(domain, new DnsDSRecordData(keyTag, algorithm, digestType, digest));
        }

        public void AddTrustAnchor(string domain, ushort keyTag, DnssecAlgorithm algorithm, DnssecDigestType digestType, string digest)
        {
            AddTrustAnchor(domain, keyTag, algorithm, digestType, Convert.FromHexString(digest));
        }

        public void AddTrustAnchor(string domain, DnsDNSKEYRecordData dnskeyRecord)
        {
            AddTrustAnchor(domain, dnskeyRecord.CreateDS(domain, DnssecDigestType.SHA256));
        }

        public void AddTrustAnchor(string domain, DnsDnsKeyFlag flags, DnssecAlgorithm algorithm, DnssecPublicKey publicKey)
        {
            AddTrustAnchor(domain, new DnsDNSKEYRecordData(flags, 3, algorithm, publicKey));
        }

        public void AddTrustAnchor(string domain, DnsDnsKeyFlag flags, DnssecAlgorithm algorithm, byte[] publicKey)
        {
            AddTrustAnchor(domain, flags, algorithm, DnssecPublicKey.Parse(algorithm, publicKey));
        }

        public void AddTrustAnchor(string domain, DnsDnsKeyFlag flags, DnssecAlgorithm algorithm, string publicKey)
        {
            AddTrustAnchor(domain, flags, algorithm, Convert.FromBase64String(publicKey));
        }

        #endregion

        #region property

        internal static IReadOnlyList<NameServerAddress> IPv4RootHints
        { get { return IPv4_ROOT_HINTS; } }

        internal static IReadOnlyList<NameServerAddress> IPv6RootHints
        { get { return IPv6_ROOT_HINTS; } }

        public IReadOnlyList<NameServerAddress> Servers
        { get { return _servers; } }

        public IDnsCache? Cache
        {
            get { return _cache; }
            set { _cache = value; }
        }

        public NetProxy? Proxy
        {
            get { return _proxy; }
            set { _proxy = value; }
        }

        public IPv6Mode IPv6Mode
        {
            get { return _ipv6Mode; }
            set { _ipv6Mode = value; }
        }

        public ushort UdpPayloadSize
        {
            get { return _udpPayloadSize; }
            set { _udpPayloadSize = value; }
        }

        public bool RandomizeName
        {
            get { return _randomizeName; }
            set { _randomizeName = value; }
        }

        public bool DnssecValidation
        {
            get { return _dnssecValidation; }
            set { _dnssecValidation = value; }
        }

        public bool DnsNameServerIdentifier
        {
            get { return _nameServerIdentifier; }
            set { _nameServerIdentifier = value; }
        }

        public NetworkAddress? EDnsClientSubnet
        {
            get { return _eDnsClientSubnet; }
            set { _eDnsClientSubnet = value; }
        }

        public bool AdvancedForwardingClientSubnet
        {
            get { return _advancedForwardingClientSubnet; }
            set { _advancedForwardingClientSubnet = value; }
        }

        public string? ConditionalForwardingZoneCut
        {
            get { return _conditionalForwardingZoneCut; }
            set
            {
                if (string.IsNullOrEmpty(value))
                    _conditionalForwardingZoneCut = null;
                else
                    _conditionalForwardingZoneCut = value;
            }
        }

        public int Retries
        {
            get { return _retries; }
            set { _retries = value; }
        }

        public int Timeout
        {
            get { return _timeout; }
            set { _timeout = value; }
        }

        public int Concurrency
        {
            get { return _concurrency; }
            set { _concurrency = value; }
        }

        public IDictionary<string, IReadOnlyList<DnsResourceRecord>> TrustAnchors
        {
            get
            {
                if (_trustAnchors is null)
                    _trustAnchors = new Dictionary<string, IReadOnlyList<DnsResourceRecord>>();

                return _trustAnchors;
            }
        }

        #endregion

        class ResolverData
        {
            public readonly DnsQuestionRecord Question;
            public readonly string ZoneCut;
            public readonly bool DnssecValidationState;
            public readonly IReadOnlyList<DnsResourceRecord>? LastDSRecords;
            public readonly IList<NameServerAddress> NameServers;
            public readonly int NameServerIndex;
            public readonly int ReferralLimit;
            public readonly int HopCount;
            public readonly DnsDatagram? LastResponse;
            public readonly Exception? LastException;

            public ResolverData(DnsQuestionRecord question, string zoneCut, bool dnssecValidationState, IReadOnlyList<DnsResourceRecord>? lastDSRecords, IList<NameServerAddress> nameServers, int nameServerIndex, int referralLimit, int hopCount, DnsDatagram? lastResponse, Exception? lastException)
            {
                Question = question;
                ZoneCut = zoneCut;
                DnssecValidationState = dnssecValidationState;
                LastDSRecords = lastDSRecords;
                NameServers = nameServers;
                NameServerIndex = nameServerIndex;
                ReferralLimit = referralLimit;
                HopCount = hopCount;
                LastResponse = lastResponse;
                LastException = lastException;
            }
        }

        public class ResolverContext
        {
            #region variables

            int _maxOutboundRequests = MAX_OUTBOUND_REQUESTS;

            int _maxCryptoFailures = KEY_TRAP_MAX_CRYPTO_FAILURES;
            int _maxCryptoValidations = KEY_TRAP_MAX_RRSET_VALIDATIONS_PER_SUSPENSION;
            int _maxCryptoSuspensions = KEY_TRAP_MAX_RRSET_VALIDATION_SUSPENSIONS;

            int _maxNsec3Hashes = NSEC3_MAX_HASHES_PER_SUSPENSION;
            int _maxNsec3Suspensions = NSEC3_MAX_SUSPENSIONS;

            #endregion

            #region internal

            internal void DecrementMaxOutboundRequests()
            {
                _maxOutboundRequests--;
            }

            internal void DecrementMaxCryptoFailures()
            {
                _maxCryptoFailures--;
            }

            internal void DecrementMaxCryptoValidations()
            {
                _maxCryptoValidations--;
            }

            internal void DecrementMaxCryptoSuspensions()
            {
                _maxCryptoSuspensions--;
            }

            internal void DecrementMaxNsec3Hashes()
            {
                _maxNsec3Hashes--;
            }

            internal void DecrementMaxNsec3Suspensions()
            {
                _maxNsec3Suspensions--;
            }

            internal void ResetMaxCryptoValidations()
            {
                _maxCryptoValidations = KEY_TRAP_MAX_RRSET_VALIDATIONS_PER_SUSPENSION;
            }

            internal void ResetMaxNsec3Hashes()
            {
                _maxNsec3Hashes = NSEC3_MAX_HASHES_PER_SUSPENSION;
            }

            #endregion

            #region properties

            public int MaxOutboundRequests
            { get { return _maxOutboundRequests; } }

            public int MaxCryptoFailures
            { get { return _maxCryptoFailures; } }

            public int MaxCryptoValidations
            { get { return _maxCryptoValidations; } }

            public int MaxCryptoSuspensions
            { get { return _maxCryptoSuspensions; } }

            public int MaxNsec3Hashes
            { get { return _maxNsec3Hashes; } }

            public int MaxNsec3Suspensions
            { get { return _maxNsec3Suspensions; } }

            #endregion
        }
    }
}
