// AWS Security Group Visualizer
// Stateless, offline-first SPA for visualizing Security Group ingress rules

class SecurityGroupVisualizer {
    constructor() {
        this.data = {
            securityGroups: null,
            networkInterfaces: null,
            instances: null,
            prefixLists: null,
            vpcs: null
        };

        this.network = null;
        this.nodes = [];
        this.edges = [];
        this.edgeRules = new Map(); // Map edge ID to rule details
        this._cachedEnis = null; // Cache for extracted network interfaces
        this.selectedVpcId = ''; // Selected VPC ID for filtering
        this.sidebarCollapsed = false;
        this.allFilesUploadedOnce = false; // Track if all files have been uploaded at least once

        this.init();
    }

    init() {
        this.setupFileUpload();
        this.setupVpcFilter();
        this.setupSidebarToggle();
        this.updateStatus();
        this.clearVisualization(); // Show initial placeholder
    }

    setupFileUpload() {
        const fileInput = document.getElementById('file-upload-input');
        if (!fileInput) return;

        fileInput.addEventListener('change', (e) => this.handleMultiFileUpload(e));
        
        // Add click handler to the wrapper div
        const wrapper = fileInput.closest('.file-input-wrapper');
        const fileInputDiv = wrapper ? wrapper.querySelector('.file-input') : null;
        if (wrapper && fileInputDiv) {
            fileInputDiv.addEventListener('click', (e) => {
                if (e.target !== fileInput) {
                    fileInput.value = '';
                    fileInput.click();
                }
            });
        }
    }

    setupVpcFilter() {
        const vpcSelect = document.getElementById('vpc-select');
        vpcSelect.addEventListener('change', (e) => {
            this.selectedVpcId = e.target.value;
            this.updateVisualization();
        });
    }

    setupSidebarToggle() {
        const toggle = document.getElementById('sidebar-toggle');
        const sidebar = document.querySelector('.sidebar');
        
        toggle.addEventListener('click', () => {
            this.sidebarCollapsed = !this.sidebarCollapsed;
            this.updateSidebarState();
        });
    }

    updateSidebarState() {
        const sidebar = document.querySelector('.sidebar');
        const toggle = document.getElementById('sidebar-toggle');
        const toggleIcon = toggle.querySelector('svg path');
        
        if (this.sidebarCollapsed) {
            sidebar.classList.add('collapsed');
            // Rotate arrow to point right
            toggleIcon.setAttribute('d', 'M15 18l-6-6 6-6');
        } else {
            sidebar.classList.remove('collapsed');
            // Rotate arrow to point left
            toggleIcon.setAttribute('d', 'M9 18l6-6-6-6');
        }
    }

    detectApiType(json) {
        // Check for SecurityGroups
        if (json.SecurityGroups && Array.isArray(json.SecurityGroups)) {
            // Verify it's actually security groups (has GroupId)
            if (json.SecurityGroups.length > 0 && json.SecurityGroups[0].GroupId) {
                return 'securityGroups';
            }
        }
        if (Array.isArray(json) && json.length > 0 && json[0].GroupId && json[0].IpPermissions) {
            return 'securityGroups';
        }
        
        // Check for NetworkInterfaces
        if (json.NetworkInterfaces && Array.isArray(json.NetworkInterfaces)) {
            if (json.NetworkInterfaces.length > 0 && json.NetworkInterfaces[0].NetworkInterfaceId) {
                return 'networkInterfaces';
            }
        }
        if (Array.isArray(json) && json.length > 0 && json[0].NetworkInterfaceId) {
            return 'networkInterfaces';
        }
        
        // Check for Instances (nested in Reservations)
        if (json.Reservations && Array.isArray(json.Reservations)) {
            if (json.Reservations.length > 0 && 
                json.Reservations[0].Instances && 
                Array.isArray(json.Reservations[0].Instances) &&
                json.Reservations[0].Instances.length > 0 &&
                json.Reservations[0].Instances[0].InstanceId) {
                return 'instances';
            }
        }
        if (Array.isArray(json) && json.length > 0 && json[0].InstanceId && json[0].State) {
            return 'instances';
        }
        
        // Check for PrefixLists
        if (json.PrefixLists && Array.isArray(json.PrefixLists)) {
            if (json.PrefixLists.length > 0 && json.PrefixLists[0].PrefixListId) {
                return 'prefixLists';
            }
        }
        if (Array.isArray(json) && json.length > 0 && json[0].PrefixListId) {
            return 'prefixLists';
        }
        
        // Check for VPCs
        if (json.Vpcs && Array.isArray(json.Vpcs)) {
            if (json.Vpcs.length > 0 && json.Vpcs[0].VpcId) {
                return 'vpcs';
            }
        }
        if (Array.isArray(json) && json.length > 0 && json[0].VpcId && json[0].CidrBlock) {
            return 'vpcs';
        }
        
        return null; // Unknown type
    }

    async handleMultiFileUpload(event) {
        const files = Array.from(event.target.files);
        if (files.length === 0) return;
        
        const statusDiv = document.getElementById('upload-status');
        const results = [];
        const apiTypeNames = {
            'securityGroups': 'Security Groups',
            'networkInterfaces': 'Network Interfaces',
            'instances': 'Instances',
            'prefixLists': 'Prefix Lists',
            'vpcs': 'VPCs'
        };
        
        // Store file names for each API type
        const loadedFiles = {};
        
        for (const file of files) {
            try {
                const text = await file.text();
                const json = JSON.parse(text);
                const apiType = this.detectApiType(json);
                
                if (!apiType) {
                    results.push({
                        file: file.name,
                        success: false,
                        error: 'Could not detect API type'
                    });
                    continue;
                }
                
                // Check if this API type already has data
                if (this.data[apiType]) {
                    results.push({
                        file: file.name,
                        success: false,
                        error: `${apiTypeNames[apiType]} already loaded`,
                        apiType: apiType
                    });
                    continue;
                }
                
                this.data[apiType] = json;
                if (!loadedFiles[apiType]) {
                    loadedFiles[apiType] = [];
                }
                loadedFiles[apiType].push(file.name);
                results.push({
                    file: file.name,
                    success: true,
                    apiType: apiType
                });
                
            } catch (error) {
                results.push({
                    file: file.name,
                    success: false,
                    error: error.message
                });
            }
        }
        
        // Update upload status
        const successCount = results.filter(r => r.success).length;
        const failedCount = results.filter(r => !r.success).length;
        
        if (statusDiv) {
            let statusText = '';
            if (successCount > 0) {
                statusText = `✓ Loaded ${successCount} file(s)`;
                statusDiv.style.color = '#28a745';
            }
            if (failedCount > 0) {
                statusText += (statusText ? ' | ' : '') + `✗ ${failedCount} failed`;
                if (successCount === 0) {
                    statusDiv.style.color = '#dc3545';
                }
            }
            statusDiv.textContent = statusText;
        }
        
        this.updateStatus();
        if (this.data.securityGroups || this.data.vpcs) {
            this.updateVpcDropdown();
        }
        this.updateVisualization();
        
        // Reset the input to allow re-uploading the same files
        event.target.value = '';
    }

    updateStatus() {
        const statusList = document.getElementById('status-list');
        const required = [
            { key: 'securityGroups', label: 'Security Groups' },
            { key: 'networkInterfaces', label: 'Network Interfaces' },
            { key: 'instances', label: 'Instances' },
            { key: 'prefixLists', label: 'Prefix Lists' },
            { key: 'vpcs', label: 'VPCs' }
        ];

        statusList.innerHTML = required.map(item => {
            const loaded = this.data[item.key] !== null;
            const statusClass = loaded ? 'loaded' : 'missing';
            return `
                <li>
                    <span class="status-indicator ${statusClass}"></span>
                    ${item.label}
                </li>
            `;
        }).join('');

        // Check if all files are uploaded for the first time
        const allLoaded = required.every(item => this.data[item.key] !== null);
        if (allLoaded && !this.allFilesUploadedOnce) {
            this.allFilesUploadedOnce = true;
            // Auto-collapse sidebar
            this.sidebarCollapsed = true;
            this.updateSidebarState();
        }
    }

    updateVpcDropdown() {
        const vpcSelect = document.getElementById('vpc-select');
        const currentValue = vpcSelect.value;
        
        // Clear existing options
        vpcSelect.innerHTML = '';
        
        // Try to get VPCs from VPCs API first (has names and CIDR info)
        let vpcs = [];
        let vpcIdToName = new Map();
        
        if (this.data.vpcs) {
            const vpcsFromApi = this.extractVpcs(this.data.vpcs);
            vpcsFromApi.forEach(vpc => {
                vpcs.push({ VpcId: vpc.VpcId });
                // Store VPC name if available
                if (vpc.Tags) {
                    const nameTag = vpc.Tags.find(t => t.Key === 'Name');
                    if (nameTag) {
                        vpcIdToName.set(vpc.VpcId, nameTag.Value);
                    }
                }
            });
        }
        
        // If no VPCs from API, extract from Security Groups
        if (vpcs.length === 0 && this.data.securityGroups) {
            const securityGroups = this.extractSecurityGroups(this.data.securityGroups);
            const uniqueVpcIds = new Set();
            securityGroups.forEach(sg => {
                if (sg.VpcId) {
                    uniqueVpcIds.add(sg.VpcId);
                }
            });
            vpcs = Array.from(uniqueVpcIds).map(vpcId => ({ VpcId: vpcId }));
        }
        
        if (vpcs.length === 0) {
            this.selectedVpcId = '';
            return;
        }
        
        // Count security groups per VPC to find the one with most groups
        const vpcGroupCounts = new Map();
        if (this.data.securityGroups) {
            const securityGroups = this.extractSecurityGroups(this.data.securityGroups);
            securityGroups.forEach(sg => {
                if (sg.VpcId) {
                    vpcGroupCounts.set(sg.VpcId, (vpcGroupCounts.get(sg.VpcId) || 0) + 1);
                }
            });
        }
        
        // Populate dropdown
        vpcs.forEach(vpc => {
            const option = document.createElement('option');
            option.value = vpc.VpcId;
            
            // Use stored name if available, otherwise just VPC ID
            const vpcName = vpcIdToName.get(vpc.VpcId);
            const groupCount = vpcGroupCounts.get(vpc.VpcId) || 0;
            const label = vpcName 
                ? `${vpcName} (${vpc.VpcId})`
                : vpc.VpcId;
            option.textContent = label;
            vpcSelect.appendChild(option);
        });
        
        // Restore selection if it still exists, otherwise default to VPC with most groups
        if (currentValue && vpcs.some(v => v.VpcId === currentValue)) {
            vpcSelect.value = currentValue;
            this.selectedVpcId = currentValue;
        } else {
            // Find VPC with most security groups, or fall back to first VPC
            let defaultVpcId = vpcs[0].VpcId;
            let maxGroups = 0;
            
            vpcs.forEach(vpc => {
                const count = vpcGroupCounts.get(vpc.VpcId) || 0;
                if (count > maxGroups) {
                    maxGroups = count;
                    defaultVpcId = vpc.VpcId;
                }
            });
            
            vpcSelect.value = defaultVpcId;
            this.selectedVpcId = defaultVpcId;
            // Trigger visualization update
            this.updateVisualization();
        }
    }

    updateVisualization() {
        // Auto-update visualization when data changes
        try {
            if (this.data.securityGroups) {
                this.buildGraph();
                this.renderGraph();
            } else {
                // Clear visualization if no security groups yet
                this.clearVisualization();
            }
        } catch (error) {
            console.error('Visualization error:', error);
            // Don't show alert for auto-updates, just log
        }
    }


    clearVisualization() {
        const container = document.getElementById('network');
        if (container) {
            container.innerHTML = '<div style="display: flex; align-items: center; justify-content: center; height: 100%; color: #666; font-size: 14px;">Upload Security Groups JSON to begin visualization</div>';
        }
        this.network = null;
        this.nodes = [];
        this.edges = [];
        this.edgeRules.clear();
    }

    buildGraph() {
        this.nodes = [];
        this.edges = [];
        this.edgeRules.clear();
        this._cachedEnis = null; // Clear cache for new graph build

        // Handle case where security groups aren't loaded yet
        if (!this.data.securityGroups) {
            return;
        }

        const sgData = this.data.securityGroups;
        const prefixLists = this.parsePrefixLists();
        const vpcCidrs = this.parseVpcCidrs(); // Map VPC ID -> array of CIDR blocks
        
        // Get CIDR blocks for the selected VPC
        let allVpcCidrBlocks = [];
        if (this.selectedVpcId && vpcCidrs.has(this.selectedVpcId)) {
            allVpcCidrBlocks = vpcCidrs.get(this.selectedVpcId);
        } else if (!this.selectedVpcId) {
            // No VPC selected, can't proceed
            return;
        }
        // If VPC is selected but CIDR data not available yet, continue with empty CIDR blocks
        // (internal/external coloring won't work, but visualization will)
        
        const sgMap = new Map(); // sg-id -> node index

        // Extract Security Groups from API response
        let securityGroups = this.extractSecurityGroups(sgData);
        
        // Filter by selected VPC (always required now, no "All VPCs" option)
        if (this.selectedVpcId) {
            securityGroups = securityGroups.filter(sg => sg.VpcId === this.selectedVpcId);
        } else {
            // If no VPC selected yet, don't show anything (wait for VPC selection)
            return;
        }
        
        // If no security groups found, return early
        if (!securityGroups || securityGroups.length === 0) {
            return;
        }

        // Create nodes for each Security Group
        securityGroups.forEach((sg, index) => {
            sgMap.set(sg.GroupId, index);
            const label = this.getSecurityGroupLabel(sg);
            
            // Check if this security group is internal-only (all ingress from within VPC)
            // Use selected VPC's CIDR blocks if a VPC is selected, otherwise use all
            const vpcCidrBlocksForSg = this.selectedVpcId && vpcCidrs.has(sg.VpcId)
                ? vpcCidrs.get(sg.VpcId)
                : (vpcCidrs.get(sg.VpcId) || []);
            const isInternal = this.isSecurityGroupInternal(sg, securityGroups, vpcCidrBlocksForSg, prefixLists);
            const groupType = isInternal ? 'securityGroupInternal' : 'securityGroup';
            
            // Store security group data for node details
            this.nodes.push({
                id: index,
                label: label,
                group: groupType,
                title: `Security Group: ${sg.GroupId}\nVPC: ${sg.VpcId || 'default'}\nName: ${sg.GroupName || 'N/A'}${isInternal ? '\nInternal-only (all ingress from within VPC)' : ''}`,
                sgId: sg.GroupId,
                sgData: sg
            });
        });

        // Process ingress rules to create edges
        securityGroups.forEach((sg, sgIndex) => {
            if (!sg.IpPermissions || !Array.isArray(sg.IpPermissions)) {
                return;
            }

            sg.IpPermissions.forEach(permission => {
                const protocol = permission.IpProtocol === '-1' ? 'All' : permission.IpProtocol;
                const fromPort = permission.FromPort !== undefined ? permission.FromPort : 'Any';
                const toPort = permission.ToPort !== undefined ? permission.ToPort : 'Any';
                const portRange = fromPort === toPort ? fromPort : `${fromPort}-${toPort}`;

                // Process each source in the rule
                if (permission.UserIdGroupPairs && permission.UserIdGroupPairs.length > 0) {
                    permission.UserIdGroupPairs.forEach(pair => {
                        const sourceSgId = pair.GroupId || pair.GroupName;
                        const sourceIndex = sgMap.get(sourceSgId);
                        
                        // Only create edge if source security group is in the filtered set
                        if (sourceIndex !== undefined) {
                            const edgeId = `${sourceIndex}-${sgIndex}`;
                            this.addEdge(sourceIndex, sgIndex, {
                                type: 'securityGroup',
                                source: sourceSgId,
                                protocol,
                                portRange,
                                rule: permission
                            });
                        }
                    });
                }

                // Process CIDR sources
                if (permission.IpRanges && permission.IpRanges.length > 0) {
                    permission.IpRanges.forEach(range => {
                        const cidr = range.CidrIp || '0.0.0.0/0';
                        const cidrNodeId = this.getOrCreateCidrNode(cidr, allVpcCidrBlocks);
                        const edgeId = `${cidrNodeId}-${sgIndex}`;
                        
                        this.addEdge(cidrNodeId, sgIndex, {
                            type: 'cidr',
                            source: cidr,
                            protocol,
                            portRange,
                            description: range.Description || '',
                            rule: permission
                        });
                    });
                }

                // Process Prefix List sources
                if (permission.PrefixListIds && permission.PrefixListIds.length > 0) {
                    permission.PrefixListIds.forEach(prefixListId => {
                        const prefixListInfo = prefixLists.get(prefixListId.PrefixListId);
                        const prefixNodeId = this.getOrCreatePrefixListNode(prefixListId.PrefixListId, prefixListInfo);
                        const edgeId = `${prefixNodeId}-${sgIndex}`;
                        
                        this.addEdge(prefixNodeId, sgIndex, {
                            type: 'prefixList',
                            source: prefixListId.PrefixListId,
                            protocol,
                            portRange,
                            rule: permission
                        });
                    });
                }
            });
        });
    }

    extractSecurityGroups(data) {
        // Handle different possible response formats
        if (Array.isArray(data)) {
            return data;
        }
        if (data && data.SecurityGroups && Array.isArray(data.SecurityGroups)) {
            return data.SecurityGroups;
        }
        if (data && data.Reservations && Array.isArray(data.Reservations)) {
            // Sometimes nested in Reservations
            return data.Reservations.flatMap(r => r.Instances || [])
                .flatMap(i => i.SecurityGroups || []);
        }
        return [];
    }

    parsePrefixLists() {
        const map = new Map();
        if (!this.data.prefixLists) return map;

        const prefixLists = this.extractPrefixLists(this.data.prefixLists);
        prefixLists.forEach(pl => {
            map.set(pl.PrefixListId, pl);
        });
        return map;
    }

    extractPrefixLists(data) {
        if (Array.isArray(data)) {
            return data;
        }
        if (data && data.PrefixLists && Array.isArray(data.PrefixLists)) {
            return data.PrefixLists;
        }
        return [];
    }

    getSecurityGroupLabel(sg) {
        // Try to get a meaningful label
        const name = sg.GroupName || '';
        const id = sg.GroupId || '';
        
        // Try to get instance name from network interfaces
        if (this.data.networkInterfaces) {
            const eni = this.findEniForSecurityGroup(sg.GroupId);
            if (eni && eni.Attachment && eni.Attachment.InstanceId) {
                const instance = this.findInstance(eni.Attachment.InstanceId);
                if (instance && instance.Tags) {
                    const nameTag = instance.Tags.find(t => t.Key === 'Name');
                    if (nameTag) {
                        return `${nameTag.Value}\n(${id})`;
                    }
                }
            }
        }

        return name ? `${name}\n(${id})` : id;
    }

    findEniForSecurityGroup(sgId) {
        // Use cached ENIs to avoid repeated extraction
        if (this._cachedEnis === null) {
            this._cachedEnis = this.extractNetworkInterfaces(this.data.networkInterfaces);
        }
        return this._cachedEnis.find(eni => 
            eni.Groups && eni.Groups.some(g => g.GroupId === sgId)
        );
    }

    findAllEnisForSecurityGroup(sgId) {
        // Find all network interfaces associated with a security group
        if (this._cachedEnis === null) {
            this._cachedEnis = this.extractNetworkInterfaces(this.data.networkInterfaces);
        }
        return this._cachedEnis.filter(eni => 
            eni.Groups && eni.Groups.some(g => g.GroupId === sgId)
        );
    }

    getEniInfo(eni) {
        // Get formatted information about a network interface for display in node
        const eniId = eni.NetworkInterfaceId || 'N/A';
        let parts = [];
        
        if (eni.PrivateIpAddress) {
            parts.push(eni.PrivateIpAddress);
        }
        
        if (eni.Attachment && eni.Attachment.InstanceId) {
            const instance = this.findInstance(eni.Attachment.InstanceId);
            if (instance && instance.Tags) {
                const nameTag = instance.Tags.find(t => t.Key === 'Name');
                if (nameTag) {
                    parts.push(nameTag.Value);
                }
            }
        }
        
        return parts.length > 0 ? `${eniId} (${parts.join(', ')})` : eniId;
    }


    extractNetworkInterfaces(data) {
        if (!data) {
            return [];
        }
        if (Array.isArray(data)) {
            return data;
        }
        if (data.NetworkInterfaces && Array.isArray(data.NetworkInterfaces)) {
            return data.NetworkInterfaces;
        }
        return [];
    }

    findInstance(instanceId) {
        if (!this.data.instances) return null;
        const instances = this.extractInstances(this.data.instances);
        return instances.find(i => i.InstanceId === instanceId);
    }

    extractInstances(data) {
        if (!data) return [];
        if (Array.isArray(data)) return data;
        if (data.Reservations && Array.isArray(data.Reservations)) {
            return data.Reservations.flatMap(r => r.Instances || []);
        }
        return [];
    }

    parseVpcCidrs() {
        // Returns a Map: VPC ID -> array of CIDR blocks
        const vpcCidrMap = new Map();
        
        if (!this.data.vpcs) {
            return vpcCidrMap;
        }

        const vpcs = this.extractVpcs(this.data.vpcs);
        vpcs.forEach(vpc => {
            const cidrBlocks = [];
            
            // Main VPC CIDR block
            if (vpc.CidrBlock) {
                cidrBlocks.push(vpc.CidrBlock);
            }
            
            // IPv6 CIDR blocks
            if (vpc.Ipv6CidrBlockAssociationSet) {
                vpc.Ipv6CidrBlockAssociationSet.forEach(block => {
                    if (block.Ipv6CidrBlock) {
                        cidrBlocks.push(block.Ipv6CidrBlock);
                    }
                });
            }
            
            // Additional CIDR blocks
            if (vpc.CidrBlockAssociationSet) {
                vpc.CidrBlockAssociationSet.forEach(block => {
                    if (block.CidrBlock) {
                        cidrBlocks.push(block.CidrBlock);
                    }
                });
            }
            
            if (cidrBlocks.length > 0) {
                vpcCidrMap.set(vpc.VpcId, cidrBlocks);
            }
        });
        
        return vpcCidrMap;
    }

    extractVpcs(data) {
        if (!data) return [];
        if (Array.isArray(data)) return data;
        if (data.Vpcs && Array.isArray(data.Vpcs)) {
            return data.Vpcs;
        }
        return [];
    }

    isCidrContainedInVpc(cidr, vpcCidrBlocks) {
        // Check if a CIDR block is entirely contained within any of the VPC's CIDR blocks
        if (!vpcCidrBlocks || vpcCidrBlocks.length === 0) {
            return false;
        }
        
        // Parse the CIDR to check
        const cidrParts = cidr.split('/');
        if (cidrParts.length !== 2) {
            return false; // Invalid CIDR format
        }
        
        const cidrIp = cidrParts[0];
        const cidrPrefix = parseInt(cidrParts[1], 10);
        
        // Check against each VPC CIDR block
        for (const vpcCidr of vpcCidrBlocks) {
            const vpcParts = vpcCidr.split('/');
            if (vpcParts.length !== 2) continue;
            
            const vpcIp = vpcParts[0];
            const vpcPrefix = parseInt(vpcParts[1], 10);
            
            // A CIDR A is contained in CIDR B if:
            // 1. The network address of A is within B
            // 2. The prefix length of A is >= prefix length of B (A is smaller or equal to B)
            if (vpcPrefix <= cidrPrefix) {
                // Check if the CIDR's network address is within the VPC CIDR
                if (this.isIpInCidr(cidrIp, vpcCidr)) {
                    // Also verify the entire CIDR range is within VPC
                    // Calculate the last IP in the CIDR and check it's also in VPC
                    const cidrLastIp = this.getLastIpInCidr(cidrIp, cidrPrefix);
                    if (this.isIpInCidr(cidrLastIp, vpcCidr)) {
                        return true;
                    }
                }
            }
        }
        
        return false;
    }

    isIpInCidr(ip, cidr) {
        // Check if an IP address is within a CIDR block
        const [cidrIp, prefix] = cidr.split('/');
        const prefixLen = parseInt(prefix, 10);
        
        const ipNum = this.ipToNumber(ip);
        const cidrIpNum = this.ipToNumber(cidrIp);
        const mask = (0xFFFFFFFF << (32 - prefixLen)) >>> 0;
        
        return (ipNum & mask) === (cidrIpNum & mask);
    }

    getLastIpInCidr(ip, prefixLen) {
        // Get the last (broadcast) IP address in a CIDR block
        const ipNum = this.ipToNumber(ip);
        const hostBits = 32 - prefixLen;
        const lastIpNum = (ipNum | ((1 << hostBits) - 1)) >>> 0;
        return this.numberToIp(lastIpNum);
    }

    numberToIp(num) {
        // Convert number back to IPv4 address
        return [
            (num >>> 24) & 0xFF,
            (num >>> 16) & 0xFF,
            (num >>> 8) & 0xFF,
            num & 0xFF
        ].join('.');
    }

    ipToNumber(ip) {
        // Convert IPv4 address to number
        return ip.split('.').reduce((acc, octet) => (acc << 8) + parseInt(octet, 10), 0) >>> 0;
    }

    isSecurityGroupInternal(sg, allSecurityGroups, vpcCidrBlocks, prefixLists) {
        // Check if all ingress sources are within the VPC's CIDR blocks
        if (!sg.VpcId) {
            return false; // Default VPC or no VPC, can't determine
        }
        
        if (!vpcCidrBlocks || vpcCidrBlocks.length === 0) {
            return false; // No VPC CIDR data available
        }
        
        // If no ingress rules, consider it internal (no external access)
        if (!sg.IpPermissions || sg.IpPermissions.length === 0) {
            return true;
        }
        
        // Check all ingress rules
        for (const permission of sg.IpPermissions) {
            // Check CIDR sources
            if (permission.IpRanges && permission.IpRanges.length > 0) {
                for (const range of permission.IpRanges) {
                    const cidr = range.CidrIp || '0.0.0.0/0';
                    // 0.0.0.0/0 means external access
                    if (cidr === '0.0.0.0/0') {
                        return false;
                    }
                    // Check if CIDR is within VPC
                    if (!this.isCidrContainedInVpc(cidr, vpcCidrBlocks)) {
                        return false;
                    }
                }
            }
            
            // Check Security Group sources
            if (permission.UserIdGroupPairs && permission.UserIdGroupPairs.length > 0) {
                for (const pair of permission.UserIdGroupPairs) {
                    const sourceSgId = pair.GroupId || pair.GroupName;
                    const sourceSg = allSecurityGroups.find(s => s.GroupId === sourceSgId || s.GroupName === sourceSgId);
                    // If source SG is in a different VPC, it's external
                    if (sourceSg && sourceSg.VpcId !== sg.VpcId) {
                        return false;
                    }
                    // If source SG not found, can't determine - assume external
                    if (!sourceSg) {
                        return false;
                    }
                }
            }
            
            // Check Prefix List sources
            if (permission.PrefixListIds && permission.PrefixListIds.length > 0) {
                for (const prefixListId of permission.PrefixListIds) {
                    const prefixListInfo = prefixLists.get(prefixListId.PrefixListId);
                    // Prefix lists in AWS don't expose their CIDR contents directly
                    // We can't determine if they're internal, so assume external
                    // (This is conservative - if we can't verify, mark as external)
                    return false;
                }
            }
        }
        
        // All sources are within VPC
        return true;
    }

    getOrCreateCidrNode(cidr, allVpcCidrBlocks) {
        // Check if CIDR node already exists
        let nodeId = this.nodes.findIndex(n => (n.group === 'cidr' || n.group === 'cidrInternal') && n.cidr === cidr);
        if (nodeId === -1) {
            nodeId = this.nodes.length;
            
            // Check if CIDR is within any VPC
            const isInternal = this.isCidrContainedInAnyVpc(cidr, allVpcCidrBlocks);
            const groupType = isInternal ? 'cidrInternal' : 'cidr';
            
            this.nodes.push({
                id: nodeId,
                label: cidr,
                group: groupType,
                title: `CIDR: ${cidr}${isInternal ? ' (within VPC)' : ''}`,
                cidr: cidr
            });
        }
        return nodeId;
    }

    isCidrContainedInAnyVpc(cidr, allVpcCidrBlocks) {
        // Check if a CIDR is contained within any VPC CIDR block
        if (!allVpcCidrBlocks || allVpcCidrBlocks.length === 0) {
            return false;
        }
        
        // 0.0.0.0/0 is always external
        if (cidr === '0.0.0.0/0') {
            return false;
        }
        
        // Check against all VPC CIDR blocks
        for (const vpcCidr of allVpcCidrBlocks) {
            if (this.isCidrContainedInVpc(cidr, [vpcCidr])) {
                return true;
            }
        }
        
        return false;
    }

    getOrCreatePrefixListNode(prefixListId, prefixListInfo) {
        // Check if Prefix List node already exists
        let nodeId = this.nodes.findIndex(n => n.group === 'prefixList' && n.prefixListId === prefixListId);
        if (nodeId === -1) {
            const label = prefixListInfo 
                ? `${prefixListInfo.PrefixListName || prefixListId}\n(${prefixListId})`
                : prefixListId;
            nodeId = this.nodes.length;
            this.nodes.push({
                id: nodeId,
                label: label,
                group: 'prefixList',
                title: `Prefix List: ${prefixListId}`,
                prefixListId: prefixListId
            });
        }
        return nodeId;
    }

    addEdge(from, to, ruleInfo) {
        const edgeId = `${from}-${to}`;
        
        // Check if edge already exists (multiple rules can create same edge)
        const existingEdge = this.edges.find(e => e.id === edgeId);
        if (existingEdge) {
            // Add rule to existing edge's rules
            const existingRules = this.edgeRules.get(edgeId) || [];
            existingRules.push(ruleInfo);
            this.edgeRules.set(edgeId, existingRules);
        } else {
            // Create new edge
            this.edges.push({
                id: edgeId,
                from: from,
                to: to,
                arrows: 'to',
                title: `${this.nodes[from].label} → ${this.nodes[to].label}`
            });
            this.edgeRules.set(edgeId, [ruleInfo]);
        }
    }

    renderGraph() {
        const container = document.getElementById('network');
        
        // Clear any placeholder message
        if (container && container.firstChild && container.firstChild.tagName === 'DIV') {
            container.innerHTML = '';
        }
        
        // If no nodes to display, show message
        if (this.nodes.length === 0) {
            if (container) {
                container.innerHTML = '<div style="display: flex; align-items: center; justify-content: center; height: 100%; color: #666; font-size: 14px;">No security groups found in uploaded data</div>';
            }
            if (this.network) {
                this.network.destroy();
                this.network = null;
            }
            return;
        }
        
        const groups = {
            securityGroup: {
                color: { background: '#4A90E2', border: '#2E5C8A' },
                shape: 'box',
                font: { color: 'white' }
            },
            securityGroupInternal: {
                color: { background: '#9B59B6', border: '#7D3C98' },
                shape: 'box',
                font: { color: 'white' }
            },
            cidr: {
                color: { background: '#F5A623', border: '#D68910' },
                shape: 'ellipse',
                font: { color: 'white' }
            },
            cidrInternal: {
                color: { background: '#E67E22', border: '#D35400' },
                shape: 'ellipse',
                font: { color: 'white' }
            },
            prefixList: {
                color: { background: '#7ED321', border: '#5BA315' },
                shape: 'diamond',
                font: { color: 'white' }
            }
        };

        const options = {
            nodes: {
                shape: 'box',
                font: {
                    size: 12,
                    face: 'monospace'
                },
                borderWidth: 2,
                shadow: true
            },
            edges: {
                arrows: {
                    to: {
                        enabled: true,
                        scaleFactor: 1.2
                    }
                },
                color: {
                    color: '#848484',
                    highlight: '#ff9900'
                },
                width: 2,
                smooth: {
                    type: 'continuous',
                    roundness: 0.5
                }
            },
            groups: groups,
            physics: {
                enabled: true,
                stabilization: {
                    iterations: 200
                },
                barnesHut: {
                    gravitationalConstant: -2000,
                    centralGravity: 0.1,
                    springLength: 200,
                    springConstant: 0.04
                }
            },
            interaction: {
                hover: true,
                tooltipDelay: 100,
                zoomView: true,
                dragView: true
            }
        };

        const data = {
            nodes: new vis.DataSet(this.nodes),
            edges: new vis.DataSet(this.edges)
        };

        // Destroy existing network if it exists (for clean updates)
        if (this.network) {
            this.network.destroy();
            this.network = null;
        }

        this.network = new vis.Network(container, data, options);

        // Handle edge click to show rule details
        this.network.on('click', (params) => {
            // Prioritize nodes over edges - if a node is clicked, show node details even if edges are also detected
            if (params.nodes.length > 0) {
                // Node clicked - show node details
                const nodeId = params.nodes[0];
                // Look up node by id property (not array index)
                const node = this.nodes.find(n => n.id === nodeId);
                if (node && node.sgId) {
                    this.showNodeDetails(node);
                    this.hideEdgeDetails();
                } else {
                    this.hideNodeDetails();
                }
            } else if (params.edges.length > 0) {
                const edgeId = params.edges[0];
                this.showEdgeDetails(edgeId);
                this.hideNodeDetails();
            } else {
                // Click outside - hide all details
                this.hideEdgeDetails();
                this.hideNodeDetails();
            }
        });
    }

    showEdgeDetails(edgeId) {
        const rules = this.edgeRules.get(edgeId);
        if (!rules) return;

        const edge = this.edges.find(e => e.id === edgeId);
        const fromNode = this.nodes.find(n => n.id === edge.from);
        const toNode = this.nodes.find(n => n.id === edge.to);

        const detailsContent = document.getElementById('details-content');
        detailsContent.innerHTML = `
            <div class="detail-item">
                <div class="detail-label">From:</div>
                <div class="detail-value">${fromNode.label}</div>
            </div>
            <div class="detail-item">
                <div class="detail-label">To:</div>
                <div class="detail-value">${toNode.label}</div>
            </div>
            ${rules.map((rule, idx) => `
                <div class="detail-item">
                    <div class="detail-label">Rule ${idx + 1}:</div>
                    <div class="detail-value">
                        Protocol: ${rule.protocol}<br>
                        Port: ${rule.portRange}<br>
                        Source Type: ${rule.type}<br>
                        ${rule.description ? `Description: ${rule.description}<br>` : ''}
                    </div>
                </div>
            `).join('')}
        `;

        const panel = document.getElementById('details-panel');
        panel.classList.add('visible');
    }

    hideEdgeDetails() {
        const panel = document.getElementById('details-panel');
        panel.classList.remove('visible');
    }

    showNodeDetails(node) {
        const panel = document.getElementById('node-details-panel');
        const content = document.getElementById('node-details-content');
        if (!panel || !content) return;

        const sg = node.sgData;
        let html = '';

        // Security Group Info
        html += `<div class="detail-section">
            <h4>Security Group Information</h4>
            <div class="detail-item">
                <span class="detail-label">ID:</span>
                <span class="detail-value">${sg.GroupId || 'N/A'}</span>
            </div>
            <div class="detail-item">
                <span class="detail-label">Name:</span>
                <span class="detail-value">${sg.GroupName || 'N/A'}</span>
            </div>
            <div class="detail-item">
                <span class="detail-label">VPC:</span>
                <span class="detail-value">${sg.VpcId || 'default'}</span>
            </div>
            <div class="detail-item">
                <span class="detail-label">Description:</span>
                <span class="detail-value">${sg.Description || 'N/A'}</span>
            </div>
        </div>`;

        // Network Interfaces
        if (this.data.networkInterfaces) {
            const enis = this.findAllEnisForSecurityGroup(sg.GroupId);
            if (enis.length > 0) {
                html += `<div class="detail-section">
                    <h4>Network Interfaces (${enis.length})</h4>
                    <ul class="eni-list">`;
                
                enis.forEach(eni => {
                    html += `<li class="eni-item">`;
                    html += `<div class="eni-id">${eni.NetworkInterfaceId || 'N/A'}</div>`;
                    
                    if (eni.PrivateIpAddress) {
                        html += `<div class="eni-detail">IP: ${eni.PrivateIpAddress}</div>`;
                    }
                    
                    if (eni.Attachment && eni.Attachment.InstanceId) {
                        const instance = this.findInstance(eni.Attachment.InstanceId);
                        if (instance) {
                            let instanceInfo = `Instance: ${eni.Attachment.InstanceId}`;
                            if (instance.Tags) {
                                const nameTag = instance.Tags.find(t => t.Key === 'Name');
                                if (nameTag) {
                                    instanceInfo = `Instance: ${nameTag.Value} (${eni.Attachment.InstanceId})`;
                                }
                            }
                            html += `<div class="eni-detail">${instanceInfo}</div>`;
                        } else {
                            html += `<div class="eni-detail">Instance: ${eni.Attachment.InstanceId}</div>`;
                        }
                    }
                    
                    if (eni.Description) {
                        html += `<div class="eni-detail">Description: ${eni.Description}</div>`;
                    }
                    
                    html += `</li>`;
                });
                
                html += `</ul></div>`;
            } else {
                html += `<div class="detail-section">
                    <h4>Network Interfaces</h4>
                    <div class="detail-item">No network interfaces found</div>
                </div>`;
            }
        }

        content.innerHTML = html;
        panel.classList.add('visible');
        
        // Add class to visualization container to adjust network height
        const visualization = document.querySelector('.visualization');
        if (visualization) {
            visualization.classList.add('node-details-visible');
        }

        // Setup toggle button and header click
        const toggle = document.getElementById('node-details-toggle');
        const header = document.getElementById('node-details-header');
        if (toggle) {
            toggle.textContent = '−';
            toggle.onclick = (e) => {
                e.stopPropagation();
                this.toggleNodeDetails();
            };
        }
        if (header) {
            header.onclick = () => this.toggleNodeDetails();
        }
    }

    hideNodeDetails() {
        const panel = document.getElementById('node-details-panel');
        if (panel) {
            panel.classList.remove('visible');
        }
        
        // Remove class from visualization container
        const visualization = document.querySelector('.visualization');
        if (visualization) {
            visualization.classList.remove('node-details-visible');
        }
    }

    toggleNodeDetails() {
        const panel = document.getElementById('node-details-panel');
        const toggle = document.getElementById('node-details-toggle');
        const content = document.getElementById('node-details-content');
        
        if (!panel || !toggle || !content) return;

        if (panel.classList.contains('collapsed')) {
            panel.classList.remove('collapsed');
            content.style.display = 'block';
            toggle.textContent = '−';
        } else {
            panel.classList.add('collapsed');
            content.style.display = 'none';
            toggle.textContent = '+';
        }
    }
}

// Initialize the application when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    new SecurityGroupVisualizer();
});

