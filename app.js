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

        this.init();
    }

    init() {
        this.setupFileInputs();
        this.setupVisualizeButton();
        this.updateStatus();
        this.clearVisualization(); // Show initial placeholder
    }

    setupFileInputs() {
        const fileInputs = document.querySelectorAll('input[type="file"]');
        fileInputs.forEach(input => {
            input.addEventListener('change', (e) => this.handleFileUpload(e));
        });
    }

    setupVisualizeButton() {
        const btn = document.getElementById('visualize-btn');
        btn.addEventListener('click', () => this.visualize());
    }

    getFilenameElementId(api) {
        // Map API keys to HTML element IDs
        const idMap = {
            'securityGroups': 'sg-filename',
            'networkInterfaces': 'eni-filename',
            'instances': 'instances-filename',
            'prefixLists': 'prefix-filename',
            'vpcs': 'vpcs-filename'
        };
        return idMap[api] || `${api}-filename`;
    }

    async handleFileUpload(event) {
        const file = event.target.files[0];
        if (!file) return;

        const api = event.target.dataset.api;
        const fileInput = event.target.closest('.file-input');
        const filenameDiv = document.getElementById(this.getFilenameElementId(api));
        const span = fileInput.querySelector('span');

        try {
            const text = await file.text();
            const json = JSON.parse(text);
            
            this.data[api] = json;

            fileInput.classList.add('has-file');
            if (span) span.textContent = file.name;
            if (filenameDiv) {
                filenameDiv.textContent = `Loaded: ${file.name}`;
                filenameDiv.style.color = '#28a745';
            }

            this.updateStatus();
            // Auto-visualize after each file upload
            this.updateVisualization();
        } catch (error) {
            console.error(`Error loading ${api}:`, error);
            if (span) span.textContent = 'Click to upload JSON';
            if (filenameDiv) {
                filenameDiv.textContent = `Error: ${error.message}`;
                filenameDiv.style.color = '#dc3545';
            }
            fileInput.classList.remove('has-file');
            this.data[api] = null;
            this.updateStatus();
            // Update visualization even on error (to reflect removed data)
            this.updateVisualization();
        }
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

        // Keep visualize button enabled for manual refresh if needed
        const btn = document.getElementById('visualize-btn');
        btn.disabled = false;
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

    visualize() {
        // Manual visualization trigger (from button)
        this.updateVisualization();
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
        const sgMap = new Map(); // sg-id -> node index

        // Extract Security Groups from API response
        const securityGroups = this.extractSecurityGroups(sgData);
        
        // If no security groups found, return early
        if (!securityGroups || securityGroups.length === 0) {
            return;
        }

        // Create nodes for each Security Group
        securityGroups.forEach((sg, index) => {
            sgMap.set(sg.GroupId, index);
            const label = this.getSecurityGroupLabel(sg);
            
            this.nodes.push({
                id: index,
                label: label,
                group: 'securityGroup',
                title: `Security Group: ${sg.GroupId}\nVPC: ${sg.VpcId || 'default'}\nName: ${sg.GroupName || 'N/A'}`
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
                        const cidrNodeId = this.getOrCreateCidrNode(cidr);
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

    getOrCreateCidrNode(cidr) {
        // Check if CIDR node already exists
        let nodeId = this.nodes.findIndex(n => n.group === 'cidr' && n.cidr === cidr);
        if (nodeId === -1) {
            nodeId = this.nodes.length;
            this.nodes.push({
                id: nodeId,
                label: cidr,
                group: 'cidr',
                title: `CIDR: ${cidr}`,
                cidr: cidr
            });
        }
        return nodeId;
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
            cidr: {
                color: { background: '#F5A623', border: '#D68910' },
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
        }

        this.network = new vis.Network(container, data, options);

        // Handle edge click to show rule details
        this.network.on('click', (params) => {
            if (params.edges.length > 0) {
                const edgeId = params.edges[0];
                this.showEdgeDetails(edgeId);
            } else {
                this.hideEdgeDetails();
            }
        });

        // Handle click outside to hide details
        this.network.on('click', (params) => {
            if (params.nodes.length === 0 && params.edges.length === 0) {
                this.hideEdgeDetails();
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
}

// Initialize the application when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    new SecurityGroupVisualizer();
});

