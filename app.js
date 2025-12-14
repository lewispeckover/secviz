// AWS Security Group Visualizer
// Stateless, offline-first SPA for visualizing Security Group ingress rules

// CLI_INJECTED_DATA_PLACEHOLDER - Replace this array with your JSON data
const CLI_INJECTED_DATA = [];

class SecurityGroupVisualizer {
    constructor() {
        // Global data store (shared across all analyses)
        this.globalData = {
            securityGroups: null,
            networkInterfaces: null,
            instances: null,
            prefixLists: null,
            vpcs: null,
            loadBalancers: null
        };

        // Analyses by VPC ID
        this.analyses = new Map(); // VPC ID -> { vpcId, vpcName, sgCount, data }

        // Current view state
        this.currentView = 'list'; // 'list' or 'detail'
        this.currentVpcId = null;

        // Staged files for upload (not processed until Create is clicked)
        this.stagedFiles = [];

        // Graph state (for detail view)
        this.network = null;
        this.nodes = [];
        this.edges = [];
        this.edgeRules = new Map(); // Map edge ID to rule details
        this._cachedEnis = null; // Cache for extracted network interfaces
        this.selectedVpcId = ''; // Selected VPC ID for filtering
        this.filterHideNoActiveInterfaces = true; // Hide SGs with no active interfaces

        // Load saved data from localStorage
        this.loadFromStorage();

        this.init();
    }

    init() {
        this.setupNavigation();
        this.setupFileUpload();
        this.setupNodeDetails();
        this.setupGraphFilters();
        this.updateAnalysesList();
        
        // Check for CLI-injected data
        this.loadCliInjectedData();
        
        // Restore view state if we have saved data
        if (this.analyses.size > 0) {
            // If we were viewing a detail view, restore it
            if (this.currentView === 'detail' && this.currentVpcId && this.analyses.has(this.currentVpcId)) {
                this.showDetailView(this.currentVpcId);
            } else {
                this.showListView();
            }
        } else {
            this.showListView();
        }
    }

    saveToStorage() {
        try {
            // Save globalData
            localStorage.setItem('secviz_globalData', JSON.stringify(this.globalData));
            
            // Save analyses (convert Map to array)
            const analysesArray = Array.from(this.analyses.entries()).map(([vpcId, analysis]) => ({
                vpcId,
                vpcName: analysis.vpcName,
                sgCount: analysis.sgCount,
                data: analysis.data
            }));
            localStorage.setItem('secviz_analyses', JSON.stringify(analysesArray));
            
            // Save view state
            localStorage.setItem('secviz_currentView', this.currentView);
            localStorage.setItem('secviz_currentVpcId', this.currentVpcId || '');
        } catch (error) {
            console.warn('Failed to save to localStorage:', error);
        }
    }

    loadFromStorage() {
        try {
            // Load globalData
            const savedGlobalData = localStorage.getItem('secviz_globalData');
            if (savedGlobalData) {
                this.globalData = JSON.parse(savedGlobalData);
            }
            
            // Load analyses (convert array back to Map)
            const savedAnalyses = localStorage.getItem('secviz_analyses');
            if (savedAnalyses) {
                const analysesArray = JSON.parse(savedAnalyses);
                this.analyses = new Map();
                analysesArray.forEach(({ vpcId, vpcName, sgCount, data }) => {
                    this.analyses.set(vpcId, {
                        vpcId,
                        vpcName,
                        sgCount,
                        data
                    });
                });
            }
            
            // Load view state
            const savedView = localStorage.getItem('secviz_currentView');
            if (savedView && (savedView === 'list' || savedView === 'detail')) {
                this.currentView = savedView;
            }
            
            const savedVpcId = localStorage.getItem('secviz_currentVpcId');
            if (savedVpcId) {
                this.currentVpcId = savedVpcId;
            }
        } catch (error) {
            console.warn('Failed to load from localStorage:', error);
            // If loading fails, start fresh
            this.globalData = {
                securityGroups: null,
                networkInterfaces: null,
                instances: null,
                prefixLists: null,
                vpcs: null,
                loadBalancers: null
            };
            this.analyses = new Map();
            this.currentView = 'list';
            this.currentVpcId = null;
        }
    }

    setupNavigation() {
        // Breadcrumb navigation
        document.querySelectorAll('.breadcrumb-item[data-view]').forEach(item => {
            item.addEventListener('click', (e) => {
                e.preventDefault();
                const view = item.dataset.view;
                if (view === 'list') {
                    this.showListView();
                }
            });
        });

        // Create Analysis button
        const createBtn = document.getElementById('create-analysis-btn');
        if (createBtn) {
            createBtn.addEventListener('click', () => {
                this.showUploadModal();
            });
        }

        // Modal close handlers
        const modalClose = document.getElementById('modal-close');
        const modalCancel = document.getElementById('modal-cancel');
        const modalCreate = document.getElementById('modal-create');
        const modalOverlay = document.getElementById('upload-modal');
        
        if (modalClose) {
            modalClose.addEventListener('click', () => this.hideUploadModal());
        }
        if (modalCancel) {
            modalCancel.addEventListener('click', () => this.hideUploadModal());
        }
        if (modalCreate) {
            modalCreate.addEventListener('click', () => this.processStagedFiles());
        }
        if (modalOverlay) {
            modalOverlay.addEventListener('click', (e) => {
                if (e.target === modalOverlay) {
                    this.hideUploadModal();
                }
            });
        }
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


    setupGraphFilters() {
        const hideNoActiveInterfacesCheckbox = document.getElementById('filter-hide-no-active-interfaces');
        
        if (hideNoActiveInterfacesCheckbox) {
            hideNoActiveInterfacesCheckbox.checked = this.filterHideNoActiveInterfaces;
            hideNoActiveInterfacesCheckbox.addEventListener('change', (e) => {
                this.filterHideNoActiveInterfaces = e.target.checked;
                this.updateVisualization();
            });
        }
    }

    setupNodeDetails() {
        const toggle = document.getElementById('node-details-toggle');
        const header = document.getElementById('node-details-header');
        const panel = document.getElementById('node-details-panel');
        
        if (toggle) {
            toggle.addEventListener('click', () => {
                panel.classList.toggle('collapsed');
                toggle.textContent = panel.classList.contains('collapsed') ? '+' : '−';
            });
        }
        
        if (header) {
            header.addEventListener('click', () => {
                panel.classList.toggle('collapsed');
                if (toggle) {
                    toggle.textContent = panel.classList.contains('collapsed') ? '+' : '−';
                }
            });
        }
    }

    showUploadModal() {
        const modal = document.getElementById('upload-modal');
        if (modal) {
            modal.classList.add('visible');
            // Clear staged files and reset UI
            this.stagedFiles = [];
            const createBtn = document.getElementById('modal-create');
            if (createBtn) {
                createBtn.disabled = true;
            }
            this.updateStagedFilesDisplay();
        }
    }

    hideUploadModal() {
        const modal = document.getElementById('upload-modal');
        if (modal) {
            modal.classList.remove('visible');
            // Clear staged files
            this.stagedFiles = [];
            const fileInput = document.getElementById('file-upload-input');
            if (fileInput) {
                fileInput.value = '';
            }
        }
    }

    showListView() {
        this.currentView = 'list';
        this.currentVpcId = null;
        document.getElementById('list-view').style.display = 'block';
        document.getElementById('detail-view').classList.remove('active');
        this.updateBreadcrumbs('list');
        this.updateAnalysesList();
        this.saveToStorage();
    }

    showDetailView(vpcId) {
        this.currentView = 'detail';
        this.currentVpcId = vpcId;
        document.getElementById('list-view').style.display = 'none';
        document.getElementById('detail-view').classList.add('active');
        this.updateBreadcrumbs('detail', vpcId);
        this.selectedVpcId = vpcId;
        this.updateVisualization();
        this.saveToStorage();
    }

    updateBreadcrumbs(view, vpcId = null) {
        const breadcrumbs = document.getElementById('breadcrumbs');
        if (!breadcrumbs) return;

        if (view === 'list') {
            breadcrumbs.innerHTML = `
                <a href="#" class="breadcrumb-item" data-view="list">Security Groups</a>
                <span class="breadcrumb-separator">›</span>
                <span class="breadcrumb-item current">Ingress Analysis</span>
            `;
            // Re-attach event listener
            const item = breadcrumbs.querySelector('.breadcrumb-item[data-view]');
            if (item) {
                item.addEventListener('click', (e) => {
                    e.preventDefault();
                    this.showListView();
                });
            }
        } else if (view === 'detail' && vpcId) {
            const analysis = this.analyses.get(vpcId);
            const vpcName = analysis ? analysis.vpcName : vpcId;
            breadcrumbs.innerHTML = `
                <a href="#" class="breadcrumb-item" data-view="list">Security Groups</a>
                <span class="breadcrumb-separator">›</span>
                <a href="#" class="breadcrumb-item" data-view="list">Ingress Analysis</a>
                <span class="breadcrumb-separator">›</span>
                <span class="breadcrumb-item current">${vpcName}</span>
            `;
            // Re-attach event listeners
            breadcrumbs.querySelectorAll('.breadcrumb-item[data-view]').forEach(item => {
                item.addEventListener('click', (e) => {
                    e.preventDefault();
                    this.showListView();
                });
            });
        }
    }

    updateAnalysesList() {
        const listItems = document.getElementById('analyses-list-items');
        if (!listItems) return;

        if (this.analyses.size === 0) {
            listItems.innerHTML = `
                <div class="empty-state">
                    <div class="empty-state-icon">📊</div>
                    <div class="empty-state-title">No analyses yet</div>
                    <div class="empty-state-description">Click "Create Analysis" to upload AWS API JSON files and create your first analysis.</div>
                </div>
            `;
            return;
        }

        const items = Array.from(this.analyses.values())
            .sort((a, b) => (a.vpcName || a.vpcId).localeCompare(b.vpcName || b.vpcId));

        listItems.innerHTML = items.map(analysis => {
            const vpcName = analysis.vpcName || analysis.vpcId;
            return `
                <div class="list-item" data-vpc-id="${analysis.vpcId}">
                    <div class="list-item-name" data-action="view">${vpcName}</div>
                    <div class="list-item-meta">${analysis.sgCount} security groups</div>
                    <div class="list-item-actions">
                        <div class="actions-menu">
                            <button class="actions-button" data-action="menu">⋯</button>
                            <div class="actions-dropdown">
                                <div class="actions-dropdown-item danger" data-action="delete">Delete</div>
                            </div>
                        </div>
                    </div>
                </div>
            `;
        }).join('');

        // Attach event listeners
        listItems.querySelectorAll('.list-item-name[data-action="view"]').forEach(item => {
            item.addEventListener('click', (e) => {
                const listItem = e.target.closest('.list-item');
                const vpcId = listItem.dataset.vpcId;
                this.showDetailView(vpcId);
            });
        });

        listItems.querySelectorAll('.actions-button[data-action="menu"]').forEach(button => {
            button.addEventListener('click', (e) => {
                e.stopPropagation();
                const dropdown = button.nextElementSibling;
                // Close other dropdowns
                document.querySelectorAll('.actions-dropdown.visible').forEach(d => {
                    if (d !== dropdown) d.classList.remove('visible');
                });
                dropdown.classList.toggle('visible');
            });
        });

        listItems.querySelectorAll('.actions-dropdown-item[data-action="delete"]').forEach(item => {
            item.addEventListener('click', (e) => {
                e.stopPropagation();
                const listItem = e.target.closest('.list-item');
                const vpcId = listItem.dataset.vpcId;
                if (confirm(`Delete analysis for ${this.analyses.get(vpcId)?.vpcName || vpcId}?`)) {
                    this.deleteAnalysis(vpcId);
                }
            });
        });

        // Close dropdowns when clicking outside
        document.addEventListener('click', (e) => {
            if (!e.target.closest('.actions-menu')) {
                document.querySelectorAll('.actions-dropdown.visible').forEach(d => {
                    d.classList.remove('visible');
                });
            }
        });
    }

    createOrUpdateAnalyses() {
        // Extract VPCs from current globalData
        const vpcs = this.extractVpcsFromData();
        this.createOrUpdateAnalysesForVpcs(vpcs);
    }

    createOrUpdateAnalysesForVpcs(vpcIds) {
        // This method updates analyses only for the specified VPC IDs
        // Used when re-uploading to replace data only for VPCs in the new upload
        const vpcIdToName = new Map();
        
        // Get VPC names
        if (this.globalData.vpcs) {
            const vpcsFromApi = this.extractVpcs(this.globalData.vpcs);
            vpcsFromApi.forEach(vpc => {
                if (vpc.Tags) {
                    const nameTag = vpc.Tags.find(t => t.Key === 'Name');
                    if (nameTag) {
                        vpcIdToName.set(vpc.VpcId, nameTag.Value);
                    }
                }
            });
        }

        // Count security groups per VPC
        const vpcGroupCounts = new Map();
        if (this.globalData.securityGroups) {
            const securityGroups = this.extractSecurityGroups(this.globalData.securityGroups);
            securityGroups.forEach(sg => {
                if (sg.VpcId) {
                    vpcGroupCounts.set(sg.VpcId, (vpcGroupCounts.get(sg.VpcId) || 0) + 1);
                }
            });
        }

        // Create or update analyses for each specified VPC
        // Filter resources by VPC to ensure each analysis only contains relevant data
        vpcIds.forEach(vpcId => {
            const existing = this.analyses.get(vpcId);
            
            // Create VPC-filtered data
            const filteredData = {
                securityGroups: this.globalData.securityGroups,
                networkInterfaces: this.filterNetworkInterfacesByVpc(vpcId),
                instances: this.filterInstancesByVpc(vpcId),
                prefixLists: this.globalData.prefixLists, // Account-level, keep all
                vpcs: this.globalData.vpcs
            };
            
            const analysis = {
                vpcId: vpcId,
                vpcName: vpcIdToName.get(vpcId) || existing?.vpcName || null,
                sgCount: vpcGroupCounts.get(vpcId) || 0,
                data: filteredData
            };
            this.analyses.set(vpcId, analysis);
        });

        this.updateAnalysesList();
        
        // Save to localStorage
        this.saveToStorage();
        
        // If viewing a detail that was updated, refresh the visualization
        if (this.currentView === 'detail' && this.currentVpcId && this.analyses.has(this.currentVpcId)) {
            this.updateVisualization();
        }
    }

    filterNetworkInterfacesByVpc(vpcId) {
        if (!this.globalData.networkInterfaces) {
            return null;
        }
        
        const allEnis = this.extractNetworkInterfaces(this.globalData.networkInterfaces);
        const filteredEnis = allEnis.filter(eni => eni.VpcId === vpcId);
        
        // Return in the same format as the original data
        if (Array.isArray(this.globalData.networkInterfaces)) {
            return filteredEnis;
        } else if (this.globalData.networkInterfaces.NetworkInterfaces) {
            return {
                ...this.globalData.networkInterfaces,
                NetworkInterfaces: filteredEnis
            };
        }
        return null;
    }

    filterInstancesByVpc(vpcId) {
        if (!this.globalData.instances) {
            return null;
        }
        
        const allInstances = this.extractInstances(this.globalData.instances);
        const filteredInstances = allInstances.filter(instance => instance.VpcId === vpcId);
        
        // Return in the same format as the original data
        if (Array.isArray(this.globalData.instances)) {
            return filteredInstances;
        } else if (this.globalData.instances.Reservations) {
            // Group instances back into reservations structure
            const reservations = [];
            
            filteredInstances.forEach(instance => {
                // Create a reservation entry for each instance
                // (simplified - in reality reservations can have multiple instances)
                reservations.push({
                    Instances: [instance]
                });
            });
            
            return {
                ...this.globalData.instances,
                Reservations: reservations
            };
        }
        return null;
    }

    extractVpcsFromData(data = null) {
        const sourceData = data || this.globalData;
        const vpcIds = new Set();
        
        // From VPCs API
        if (sourceData.vpcs) {
            const vpcs = this.extractVpcs(sourceData.vpcs);
            vpcs.forEach(vpc => {
                if (vpc.VpcId) vpcIds.add(vpc.VpcId);
            });
        }
        
        // From Security Groups
        if (sourceData.securityGroups) {
            const securityGroups = this.extractSecurityGroups(sourceData.securityGroups);
            securityGroups.forEach(sg => {
                if (sg.VpcId) vpcIds.add(sg.VpcId);
            });
        }
        
        return Array.from(vpcIds);
    }

    deleteAnalysis(vpcId) {
        this.analyses.delete(vpcId);
        if (this.currentVpcId === vpcId) {
            this.showListView();
        }
        this.updateAnalysesList();
        // Save to localStorage
        this.saveToStorage();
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
        
        // Check for Load Balancers (ELBv2)
        if (json.LoadBalancers && Array.isArray(json.LoadBalancers)) {
            if (json.LoadBalancers.length > 0 && json.LoadBalancers[0].LoadBalancerArn) {
                return 'loadBalancers';
            }
        }
        if (Array.isArray(json) && json.length > 0 && json[0].LoadBalancerArn) {
            return 'loadBalancers';
        }
        
        return null; // Unknown type
    }

    async handleMultiFileUpload(event) {
        const files = Array.from(event.target.files);
        if (files.length === 0) return;
        
        const apiTypeNames = {
            'securityGroups': 'Security Groups',
            'networkInterfaces': 'Network Interfaces',
            'instances': 'Instances',
            'prefixLists': 'Prefix Lists',
            'vpcs': 'VPCs',
            'loadBalancers': 'Load Balancers'
        };
        
        // Stage files (read and validate, but don't store yet)
        for (const file of files) {
            try {
                const text = await file.text();
                const json = JSON.parse(text);
                const apiType = this.detectApiType(json);
                
                if (!apiType) {
                    this.stagedFiles.push({
                        file: file,
                        fileName: file.name,
                        success: false,
                        error: 'Could not detect API type',
                        apiType: null
                    });
                    continue;
                }
                
                // Allow re-uploading - remove any existing staged file of the same type
                this.stagedFiles = this.stagedFiles.filter(sf => !(sf.apiType === apiType && sf.success));
                
                this.stagedFiles.push({
                    file: file,
                    fileName: file.name,
                    success: true,
                    apiType: apiType,
                    json: json
                });
                
            } catch (error) {
                this.stagedFiles.push({
                    file: file,
                    fileName: file.name,
                    success: false,
                    error: error.message,
                    apiType: null
                });
            }
        }
        
        this.updateStagedFilesDisplay();
        
        // Reset the input to allow re-uploading the same files
        event.target.value = '';
    }

    updateStagedFilesDisplay() {
        const statusDiv = document.getElementById('upload-status');
        const createBtn = document.getElementById('modal-create');
        
        const successCount = this.stagedFiles.filter(f => f.success).length;
        const failedCount = this.stagedFiles.filter(f => !f.success).length;
        
        if (statusDiv) {
            let statusText = '';
            if (successCount > 0) {
                statusText = `✓ ${successCount} file(s) ready`;
                statusDiv.style.color = '#1d8102';
            }
            if (failedCount > 0) {
                statusText += (statusText ? ' | ' : '') + `✗ ${failedCount} failed`;
                if (successCount === 0) {
                    statusDiv.style.color = '#d13212';
                }
            }
            if (this.stagedFiles.length === 0) {
                statusText = '';
            }
            statusDiv.textContent = statusText;
        }
        
        // Enable/disable Create button
        if (createBtn) {
            createBtn.disabled = successCount === 0;
        }
        
        // Update status list to show staged files
        this.updateStagedStatus();
    }

    updateStagedStatus() {
        const statusList = document.getElementById('status-list');
        if (!statusList) return;
        
        const required = [
            { key: 'securityGroups', label: 'Security Groups' },
            { key: 'networkInterfaces', label: 'Network Interfaces' },
            { key: 'instances', label: 'Instances' },
            { key: 'prefixLists', label: 'Prefix Lists' },
            { key: 'vpcs', label: 'VPCs' },
            { key: 'loadBalancers', label: 'Load Balancers', optional: true }
        ];

        statusList.innerHTML = required.map(item => {
            // Check if staged
            const staged = this.stagedFiles.find(sf => sf.apiType === item.key && sf.success);
            // Check if already in globalData
            const loaded = this.globalData[item.key] !== null;
            
            let statusClass = 'missing';
            let statusText = item.label;
            
            if (staged) {
                statusClass = 'staged';
                statusText = `${item.label} (${staged.fileName})`;
            } else if (loaded) {
                statusClass = 'loaded';
            }
            
            // Mark optional items
            if (item.optional) {
                statusText += ' (optional)';
            }
            
            return `
                <li>
                    <span class="status-indicator ${statusClass}"></span>
                    ${statusText}
                </li>
            `;
        }).join('');
        
        // Show failed files
        const failedFiles = this.stagedFiles.filter(f => !f.success);
        if (failedFiles.length > 0) {
            const failedHtml = failedFiles.map(f => `
                <li style="color: #d13212; font-size: 12px;">
                    <span class="status-indicator missing"></span>
                    ${f.fileName}: ${f.error}
                </li>
            `).join('');
            statusList.innerHTML += failedHtml;
        }
    }

    async processStagedFiles() {
        const successFiles = this.stagedFiles.filter(f => f.success);
        
        if (successFiles.length === 0) {
            return;
        }
        
        // Create a temporary data object with the new uploads merged with existing globalData
        const newData = { ...this.globalData };
        successFiles.forEach(staged => {
            newData[staged.apiType] = staged.json;
        });
        
        // Extract VPCs from the NEW data (before updating globalData)
        // These are the VPCs that appear in the uploaded data
        const vpcsInNewData = this.extractVpcsFromData(newData);
        
        // Update globalData with the new uploads (merge)
        successFiles.forEach(staged => {
            this.globalData[staged.apiType] = staged.json;
        });
        
        // Save to localStorage
        this.saveToStorage();
        
        // Update analyses only for VPCs that appear in the new upload
        // This replaces all data for those VPCs, leaving other VPCs unchanged
        this.createOrUpdateAnalysesForVpcs(vpcsInNewData);
        
        // Close modal and clear staged files
        this.hideUploadModal();
        this.updateAnalysesList();
    }

    loadCliInjectedData() {
        // Check if CLI_INJECTED_DATA has been populated
        if (!CLI_INJECTED_DATA || CLI_INJECTED_DATA.length === 0) {
            return;
        }
        
        try {
            // Process each element in the array
            const processedData = [];
            for (const json of CLI_INJECTED_DATA) {
                const apiType = this.detectApiType(json);
                if (!apiType) {
                    console.warn('Could not detect API type for one of the array elements, skipping');
                    continue;
                }
                processedData.push({
                    apiType: apiType,
                    json: json
                });
            }
            
            if (processedData.length === 0) {
                console.warn('No valid API outputs found in CLI_INJECTED_DATA');
                return;
            }
            
            // Create a temporary data object with the new data merged with existing globalData
            const newData = { ...this.globalData };
            processedData.forEach(item => {
                newData[item.apiType] = item.json;
            });
            
            // Extract VPCs from the NEW data (before updating globalData)
            const vpcsInNewData = this.extractVpcsFromData(newData);
            
            // Update globalData with the new data
            processedData.forEach(item => {
                this.globalData[item.apiType] = item.json;
            });
            
            // Save to localStorage
            this.saveToStorage();
            
            // Update analyses only for VPCs that appear in the new data
            this.createOrUpdateAnalysesForVpcs(vpcsInNewData);
            
            // Update the UI
            this.updateAnalysesList();
            
            // If we have analyses, show the first one or restore previous view
            if (this.analyses.size > 0) {
                if (this.currentView === 'detail' && this.currentVpcId && this.analyses.has(this.currentVpcId)) {
                    this.showDetailView(this.currentVpcId);
                } else {
                    // Show the first VPC analysis
                    const firstVpcId = Array.from(this.analyses.keys())[0];
                    if (firstVpcId) {
                        this.showDetailView(firstVpcId);
                    }
                }
            }
            
        } catch (error) {
            console.error('Error loading CLI-injected data:', error);
        }
    }

    updateStatus() {
        const statusList = document.getElementById('status-list');
        const required = [
            { key: 'securityGroups', label: 'Security Groups' },
            { key: 'networkInterfaces', label: 'Network Interfaces' },
            { key: 'instances', label: 'Instances' },
            { key: 'prefixLists', label: 'Prefix Lists' },
            { key: 'vpcs', label: 'VPCs' },
            { key: 'loadBalancers', label: 'Load Balancers', optional: true }
        ];

        statusList.innerHTML = required.map(item => {
            const loaded = this.globalData[item.key] !== null;
            const statusClass = loaded ? 'loaded' : 'missing';
            const label = item.optional ? `${item.label} (optional)` : item.label;
            return `
                <li>
                    <span class="status-indicator ${statusClass}"></span>
                    ${label}
                </li>
            `;
        }).join('');

        // Check if all files are uploaded for the first time
        const allLoaded = required.every(item => this.globalData[item.key] !== null);
        if (allLoaded && !this.allFilesUploadedOnce) {
            this.allFilesUploadedOnce = true;
            // Auto-collapse sidebar
            this.sidebarCollapsed = true;
            this.updateSidebarState();
        }
    }

    getCurrentData() {
        // In detail view, use the current analysis's data; otherwise use global data
        if (this.currentView === 'detail' && this.currentVpcId) {
            const analysis = this.analyses.get(this.currentVpcId);
            return analysis ? analysis.data : this.globalData;
        }
        return this.globalData;
    }


    updateVisualization() {
        // Auto-update visualization when data changes
        try {
            const data = this.getCurrentData();
            if (data.securityGroups) {
                this.buildGraph(data);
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

    buildGraph(data = null) {
        this.nodes = [];
        this.edges = [];
        this.edgeRules.clear();
        this._cachedEnis = null; // Clear cache for new graph build

        const currentData = data || this.getCurrentData();
        
        // Clear cache when switching data sources
        if (data) {
            this._cachedEnis = null;
        }

        // Handle case where security groups aren't loaded yet
        if (!currentData.securityGroups) {
            return;
        }

        const sgData = currentData.securityGroups;
        const prefixLists = this.parsePrefixLists(currentData);
        const vpcCidrs = this.parseVpcCidrs(currentData); // Map VPC ID -> array of CIDR blocks
        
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

        // Apply filters to security groups
        securityGroups = this.applySecurityGroupFilters(securityGroups, currentData);

        // If no security groups remain after filtering, return early
        if (!securityGroups || securityGroups.length === 0) {
            return;
        }

        const sgMap = new Map(); // sg-id -> node index

        // Create nodes for each Security Group
        securityGroups.forEach((sg, index) => {
            sgMap.set(sg.GroupId, index);
            const label = this.getSecurityGroupLabel(sg);
            
            // Check if this security group is internal-only (all ingress from within VPC)
            // Use selected VPC's CIDR blocks if a VPC is selected, otherwise use all
            const vpcCidrBlocksForSg = this.selectedVpcId && vpcCidrs.has(sg.VpcId)
                ? vpcCidrs.get(sg.VpcId)
                : (vpcCidrs.get(sg.VpcId) || []);
            const accessType = this.getSecurityGroupAccessType(sg, securityGroups, vpcCidrBlocksForSg, prefixLists, currentData);
            
            let groupType;
            let titleSuffix = '';
            if (accessType === 'internet') {
                groupType = 'securityGroupInternet';
                titleSuffix = '\nInternet-accessible (has public IPs or internet-routable ingress)';
            } else if (accessType === 'internal') {
                groupType = 'securityGroupInternal';
                titleSuffix = '\nInternal-only (all ingress from within VPC)';
            } else if (accessType === 'private') {
                groupType = 'securityGroup';
                titleSuffix = '\nPrivate addresses only (not internet-routable)';
            } else {
                groupType = 'securityGroup';
                titleSuffix = '\nUnknown access type';
            }
            
            // Store security group data for node details
            this.nodes.push({
                id: index,
                label: label,
                group: groupType,
                title: `Security Group: ${sg.GroupId}\nVPC: ${sg.VpcId || 'default'}\nName: ${sg.GroupName || 'N/A'}${titleSuffix}`,
                sgId: sg.GroupId,
                sgData: sg,
                fixed: false  // Allow physics to position, but prevent manual dragging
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

    parsePrefixLists(data = null) {
        const map = new Map();
        const currentData = data || this.getCurrentData();
        if (!currentData.prefixLists) return map;

        const prefixLists = this.extractPrefixLists(currentData.prefixLists);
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
        const name = sg.GroupName || '';
        const id = sg.GroupId || '';
        return name ? `${name}\n(${id})` : id;
    }

    findEniForSecurityGroup(sgId, data = null) {
        // Use cached ENIs to avoid repeated extraction
        const currentData = data || this.getCurrentData();
        if (this._cachedEnis === null) {
            if (currentData.networkInterfaces) {
                this._cachedEnis = this.extractNetworkInterfaces(currentData.networkInterfaces);
            }
        }
        return this._cachedEnis ? this._cachedEnis.find(eni => 
            eni.Groups && eni.Groups.some(g => g.GroupId === sgId)
        ) : null;
    }

    findAllEnisForSecurityGroup(sgId, data = null) {
        // Find all network interfaces associated with a security group
        const currentData = data || this.getCurrentData();
        if (this._cachedEnis === null) {
            if (currentData.networkInterfaces) {
                this._cachedEnis = this.extractNetworkInterfaces(currentData.networkInterfaces);
            }
        }
        return this._cachedEnis ? this._cachedEnis.filter(eni => 
            eni.Groups && eni.Groups.some(g => g.GroupId === sgId)
        ) : [];
    }

    applySecurityGroupFilters(securityGroups, data = null) {
        const currentData = data || this.getCurrentData();
        let filtered = [...securityGroups];

        // Filter: Hide security groups with no active interfaces or no ingress rules
        // An interface is "active" if it's not attached to an instance, or if attached to a running instance
        // This is an OR condition: hide if no active interfaces OR no ingress rules
        if (this.filterHideNoActiveInterfaces) {
            filtered = filtered.filter(sg => {
                // Check if security group has ingress rules
                const hasIngressRules = sg.IpPermissions && Array.isArray(sg.IpPermissions) && sg.IpPermissions.length > 0;
                
                const enis = this.findAllEnisForSecurityGroup(sg.GroupId, currentData);
                
                // Check if there's at least one active interface
                let hasActiveInterface = false;
                if (enis.length > 0) {
                    hasActiveInterface = enis.some(eni => {
                        // If not attached to an instance, it's active
                        if (!eni.Attachment || !eni.Attachment.InstanceId) {
                            return true;
                        }
                        
                        // If attached to an instance, check if instance is running
                        const instance = this.findInstance(eni.Attachment.InstanceId, currentData);
                        if (!instance || !instance.State) return false;
                        return instance.State.Name === 'running';
                    });
                }
                
                // Show only if has active interfaces AND has ingress rules
                return hasActiveInterface && hasIngressRules;
            });
        }

        return filtered;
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

    findInstance(instanceId, data = null) {
        const currentData = data || this.getCurrentData();
        if (!currentData.instances) return null;
        const instances = this.extractInstances(currentData.instances);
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

    parseVpcCidrs(data = null) {
        // Returns a Map: VPC ID -> array of CIDR blocks
        const vpcCidrMap = new Map();
        const currentData = data || this.getCurrentData();
        
        if (!currentData.vpcs) {
            return vpcCidrMap;
        }
        
        const vpcs = this.extractVpcs(currentData.vpcs);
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

    isPrivateIp(ip) {
        // Check if IP is in private address space (RFC 1918)
        if (!ip) return false;
        
        const parts = ip.split('.').map(Number);
        if (parts.length !== 4 || parts.some(isNaN)) return false;
        
        // 10.0.0.0/8
        if (parts[0] === 10) return true;
        
        // 172.16.0.0/12
        if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
        
        // 192.168.0.0/16
        if (parts[0] === 192 && parts[1] === 168) return true;
        
        // 169.254.0.0/16 (link-local, also private)
        if (parts[0] === 169 && parts[1] === 254) return true;
        
        return false;
    }

    isCidrPrivate(cidr) {
        // Check if CIDR block is in private address space
        if (!cidr) return false;
        
        // 0.0.0.0/0 is not private (it's everything)
        if (cidr === '0.0.0.0/0') return false;
        
        const parts = cidr.split('/');
        const ip = parts[0];
        return this.isPrivateIp(ip);
    }

    getSecurityGroupAccessType(sg, allSecurityGroups, vpcCidrBlocks, prefixLists, currentData) {
        // Returns: 'internet' | 'private' | 'internal' | 'unknown'
        // 'internet' - has public IPs or internet-routable ingress
        // 'private' - has private IPs or private CIDR ingress, but not purely VPC-internal
        // 'internal' - purely within VPC
        // 'unknown' - can't determine
        
        // First check if it's purely internal
        const isInternal = this.isSecurityGroupInternal(sg, allSecurityGroups, vpcCidrBlocks, prefixLists);
        if (isInternal) {
            return 'internal';
        }
        
        // Check if security group has public IPs attached via network interfaces
        let hasPublicIp = false;
        let hasPrivateIp = false;
        
        if (currentData && currentData.networkInterfaces) {
            const enis = this.findAllEnisForSecurityGroup(sg.GroupId, currentData);
            for (const eni of enis) {
                // Check if ENI has public IP
                if (eni.Association && eni.Association.PublicIp) {
                    if (!this.isPrivateIp(eni.Association.PublicIp)) {
                        hasPublicIp = true;
                    } else {
                        hasPrivateIp = true;
                    }
                }
            }
        }
        
        // Check if attached instances have public IPs
        if (currentData && currentData.instances) {
            const instances = this.extractInstances(currentData.instances);
            for (const instance of instances) {
                if (instance.SecurityGroups && instance.SecurityGroups.some(g => g.GroupId === sg.GroupId)) {
                    if (instance.PublicIpAddress) {
                        if (!this.isPrivateIp(instance.PublicIpAddress)) {
                            hasPublicIp = true;
                        } else {
                            hasPrivateIp = true;
                        }
                    }
                }
            }
        }
        
        // Check ingress rules
        if (!sg.IpPermissions || sg.IpPermissions.length === 0) {
            // No rules - if has public IP, it's internet; if only private IP, it's private; otherwise unknown
            if (hasPublicIp) return 'internet';
            if (hasPrivateIp) return 'private';
            return 'unknown';
        }
        
        let hasInternetRule = false;
        let hasPrivateRule = false;
        
        if (!vpcCidrBlocks || vpcCidrBlocks.length === 0) {
            // Can't determine VPC boundaries, check for 0.0.0.0/0 and private CIDRs
            for (const permission of sg.IpPermissions) {
                if (permission.IpRanges && permission.IpRanges.length > 0) {
                    for (const range of permission.IpRanges) {
                        const cidr = range.CidrIp || '0.0.0.0/0';
                        if (cidr === '0.0.0.0/0') {
                            hasInternetRule = true;
                        } else if (this.isCidrPrivate(cidr)) {
                            hasPrivateRule = true;
                        } else {
                            // Non-private, non-VPC CIDR - assume internet-routable
                            hasInternetRule = true;
                        }
                    }
                }
            }
            
            // Prefix lists - assume external (conservative)
            for (const permission of sg.IpPermissions) {
                if (permission.PrefixListIds && permission.PrefixListIds.length > 0) {
                    hasInternetRule = true;
                }
            }
        } else {
            // Check all ingress rules
            for (const permission of sg.IpPermissions) {
                // Check CIDR sources
                if (permission.IpRanges && permission.IpRanges.length > 0) {
                    for (const range of permission.IpRanges) {
                        const cidr = range.CidrIp || '0.0.0.0/0';
                        // 0.0.0.0/0 means internet access
                        if (cidr === '0.0.0.0/0') {
                            hasInternetRule = true;
                        } else if (this.isCidrPrivate(cidr)) {
                            // Private CIDR that's not in VPC
                            if (!this.isCidrContainedInVpc(cidr, vpcCidrBlocks)) {
                                hasPrivateRule = true;
                            }
                        } else if (!this.isCidrContainedInVpc(cidr, vpcCidrBlocks)) {
                            // Non-private, non-VPC CIDR - assume internet-routable
                            hasInternetRule = true;
                        }
                    }
                }
                
                // Prefix lists - assume external (conservative)
                if (permission.PrefixListIds && permission.PrefixListIds.length > 0) {
                    hasInternetRule = true;
                }
            }
        }
        
        // Determine final classification
        if (hasPublicIp || hasInternetRule) {
            return 'internet';
        }
        if (hasPrivateIp || hasPrivateRule) {
            return 'private';
        }
        
        return 'unknown';
    }

    getOrCreateCidrNode(cidr, allVpcCidrBlocks) {
        // Check if CIDR node already exists (check all possible CIDR group types)
        let nodeId = this.nodes.findIndex(n => 
            (n.group === 'cidr' || n.group === 'cidrInternal' || n.group === 'cidrInternet' || n.group === 'cidrPrivate') && n.cidr === cidr
        );
        if (nodeId === -1) {
            nodeId = this.nodes.length;
            
            // Determine CIDR classification
            const isInternal = this.isCidrContainedInAnyVpc(cidr, allVpcCidrBlocks);
            const isPrivate = this.isCidrPrivate(cidr);
            
            let groupType;
            let titleSuffix = '';
            if (isInternal) {
                groupType = 'cidrInternal'; // Green - within VPC
                titleSuffix = ' (within VPC)';
            } else if (isPrivate) {
                groupType = 'cidrPrivate'; // Blue - private addresses only
                titleSuffix = ' (private addresses)';
            } else {
                groupType = 'cidrInternet'; // Red - internet-routable
                titleSuffix = ' (internet-routable)';
            }
            
            this.nodes.push({
                id: nodeId,
                label: cidr,
                group: groupType,
                title: `CIDR: ${cidr}${titleSuffix}`,
                cidr: cidr,
                fixed: false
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

    getPrefixListAccessType(prefixListInfo, vpcCidrBlocks) {
        // Since prefix lists don't expose their CIDR contents in DescribePrefixLists,
        // we need to infer the type. Default to conservative (internet) if we can't determine.
        
        if (!prefixListInfo) {
            return 'internet'; // Conservative default
        }
        
        // Check prefix list name for common AWS-managed prefix lists
        const name = (prefixListInfo.PrefixListName || '').toLowerCase();
        
        // AWS S3, CloudFront, and other AWS services are typically internet-routable
        if (name.includes('s3') || name.includes('cloudfront') || name.includes('global')) {
            return 'internet';
        }
        
        // VPC-specific prefix lists might be internal
        if (name.includes('vpc') || name.includes('internal')) {
            // Check if we can verify it's in the VPC
            // Since we don't have CIDR contents, we'll be conservative
            return 'private'; // Could be internal, but we'll mark as private
        }
        
        // Default to internet as conservative approach (can't verify contents)
        return 'internet';
    }

    getOrCreatePrefixListNode(prefixListId, prefixListInfo) {
        // Check if Prefix List node already exists (check all possible prefix list group types)
        let nodeId = this.nodes.findIndex(n => 
            (n.group === 'prefixList' || n.group === 'prefixListInternet' || 
             n.group === 'prefixListPrivate' || n.group === 'prefixListInternal') && 
            n.prefixListId === prefixListId
        );
        if (nodeId === -1) {
            const label = prefixListInfo 
                ? `${prefixListInfo.PrefixListName || prefixListId}\n(${prefixListId})`
                : prefixListId;
            
            // Get VPC CIDR blocks for classification (if available)
            const currentData = this.getCurrentData();
            const vpcCidrs = this.parseVpcCidrs(currentData);
            const allVpcCidrBlocks = Array.from(vpcCidrs.values()).flat();
            
            const accessType = this.getPrefixListAccessType(prefixListInfo, allVpcCidrBlocks);
            
            let groupType;
            let titleSuffix = '';
            if (accessType === 'internet') {
                groupType = 'prefixListInternet';
                titleSuffix = ' (internet-routable)';
            } else if (accessType === 'private') {
                groupType = 'prefixListPrivate';
                titleSuffix = ' (private addresses)';
            } else {
                groupType = 'prefixListInternal';
                titleSuffix = ' (within VPC)';
            }
            
            nodeId = this.nodes.length;
            this.nodes.push({
                id: nodeId,
                label: label,
                group: groupType,
                title: `Prefix List: ${prefixListId}${titleSuffix}`,
                prefixListId: prefixListId,
                fixed: false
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
                color: { background: '#27AE60', border: '#1E8449' }, // Green for VPC-internal
                shape: 'box',
                font: { color: 'white' }
            },
            securityGroupInternet: {
                color: { background: '#E74C3C', border: '#C0392B' },
                shape: 'box',
                font: { color: 'white' }
            },
            cidrInternet: {
                color: { background: 'transparent', border: 'transparent' }, // Red - internet-routable
                shape: 'text',
                font: { 
                    color: '#E74C3C',
                    size: 14,
                    face: 'monospace',
                    strokeWidth: 0
                },
                shadow: {
                    enabled: true,
                    color: '#E74C3C',
                    size: 15,
                    x: 0,
                    y: 0
                }
            },
            cidrPrivate: {
                color: { background: 'transparent', border: 'transparent' }, // Blue - private addresses only
                shape: 'text',
                font: { 
                    color: '#4A90E2',
                    size: 14,
                    face: 'monospace',
                    strokeWidth: 0
                },
                shadow: {
                    enabled: true,
                    color: '#4A90E2',
                    size: 15,
                    x: 0,
                    y: 0
                }
            },
            cidrInternal: {
                color: { background: 'transparent', border: 'transparent' }, // Green - within VPC
                shape: 'text',
                font: { 
                    color: '#27AE60',
                    size: 14,
                    face: 'monospace',
                    strokeWidth: 0
                },
                shadow: {
                    enabled: true,
                    color: '#27AE60',
                    size: 15,
                    x: 0,
                    y: 0
                }
            },
            prefixListInternet: {
                color: { background: '#E74C3C', border: '#C0392B' }, // Red - internet-routable
                shape: 'diamond',
                font: { color: 'white' }
            },
            prefixListPrivate: {
                color: { background: '#4A90E2', border: '#2E5C8A' }, // Blue - private addresses only
                shape: 'diamond',
                font: { color: 'white' }
            },
            prefixListInternal: {
                color: { background: '#27AE60', border: '#1E8449' }, // Green - within VPC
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
                shadow: true,
                chosen: {
                    node: (values, id) => {
                        // Preserve original background color to prevent blue highlight
                        const node = this.nodes.find(n => n.id === id);
                        if (!node) return {};
                        
                        const groupConfig = groups[node.group];
                        const originalBg = groupConfig?.color?.background;
                        
                        if (originalBg !== undefined) {
                            return {
                                color: {
                                    background: originalBg,
                                    border: values.borderColor || groupConfig?.color?.border
                                }
                            };
                        }
                        return {};
                    }
                }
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
                hover: true,  // Keep enabled for tooltips
                tooltipDelay: 100,
                zoomView: true,
                dragView: true,
                dragNodes: true,  // Allow dragging, but we'll prevent "sticky" clicks
                selectConnectedEdges: false,
                hoverConnectedEdges: false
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

        // Handle tooltip cleanup when mouse leaves canvas
        const graphContainer = container.closest('.graph-container');
        const networkCanvas = container.querySelector('canvas');
        
        if (graphContainer && networkCanvas) {
            // Track if mouse is over canvas
            let isMouseOverCanvas = false;
            
            networkCanvas.addEventListener('mouseenter', () => {
                isMouseOverCanvas = true;
                // Reset tooltip styles to allow vis-network to show them again
                const tooltips = document.querySelectorAll('.vis-tooltip');
                tooltips.forEach(tooltip => {
                    tooltip.style.opacity = '';
                    tooltip.style.pointerEvents = '';
                    tooltip.style.transition = '';
                });
            });
            
            networkCanvas.addEventListener('mouseleave', () => {
                isMouseOverCanvas = false;
                // Hide tooltips by setting opacity and pointer-events to prevent interaction
                const tooltips = document.querySelectorAll('.vis-tooltip');
                tooltips.forEach(tooltip => {
                    tooltip.style.opacity = '0';
                    tooltip.style.pointerEvents = 'none';
                    tooltip.style.transition = 'opacity 0.1s';
                });
            });
            
            // Also handle mouse leave on graph container (for info panel, etc.)
            graphContainer.addEventListener('mouseleave', () => {
                if (!isMouseOverCanvas) {
                    // Mouse left the entire container, hide any remaining tooltips
                    const tooltips = document.querySelectorAll('.vis-tooltip');
                    tooltips.forEach(tooltip => {
                        tooltip.style.opacity = '0';
                        tooltip.style.pointerEvents = 'none';
                        tooltip.style.transition = 'opacity 0.1s';
                    });
                }
            });
        }

        // Track mouse events to distinguish clicks from drags
        // Listen to mousedown BEFORE vis-network processes it
        let mouseDownNode = null;
        let mouseDownNodePosition = null;
        let mouseDownScreenPosition = null;
        let hasMoved = false;
        let dragNodesEnabled = true;
        let restoreAnimationFrame = null;
        const DRAG_THRESHOLD = 5; // pixels

        // Track mouse position on the canvas - use DOM events directly
        const canvas = container.querySelector('canvas');
        let mouseMoveHandler = null;
        let mouseUpHandler = null;
        let mouseDownHandler = null;

        // Listen to mousedown on the container to intercept node clicks before vis-network processes them
        if (container) {
            mouseDownHandler = (e) => {
                // Convert screen coordinates to canvas coordinates
                const canvasRect = canvas ? canvas.getBoundingClientRect() : container.getBoundingClientRect();
                const canvasX = e.clientX - canvasRect.left;
                const canvasY = e.clientY - canvasRect.top;
                
                // Get node at mouse position
                const nodeId = this.network.getNodeAt({ x: canvasX, y: canvasY });
                
                if (nodeId !== undefined && nodeId !== null) {
                    mouseDownNode = nodeId;
                    const positions = this.network.getPositions([mouseDownNode]);
                    if (positions[mouseDownNode]) {
                        mouseDownNodePosition = { x: positions[mouseDownNode].x, y: positions[mouseDownNode].y };
                    }
                    hasMoved = false;
                    mouseDownScreenPosition = { x: e.clientX, y: e.clientY };
                    
                    // Track mouse movement to detect intentional drags
                    // Don't disable dragNodes here - let vis-network start the drag, we'll handle it in dragStart
                    mouseMoveHandler = (e) => {
                        if (mouseDownScreenPosition && mouseDownNode) {
                            const dx = e.clientX - mouseDownScreenPosition.x;
                            const dy = e.clientY - mouseDownScreenPosition.y;
                            const distance = Math.sqrt(dx * dx + dy * dy);
                            
                            if (distance > DRAG_THRESHOLD && !hasMoved) {
                                hasMoved = true;
                                // Stop position restoration
                                if (restoreAnimationFrame) {
                                    cancelAnimationFrame(restoreAnimationFrame);
                                    restoreAnimationFrame = null;
                                }
                                // Re-enable dragging if it was disabled
                                if (!dragNodesEnabled) {
                                    this.network.setOptions({ interaction: { dragNodes: true, dragView: true } });
                                    dragNodesEnabled = true;
                                }
                            }
                        }
                    };
                    
                    mouseUpHandler = () => {
                        // Stop position restoration
                        if (restoreAnimationFrame) {
                            cancelAnimationFrame(restoreAnimationFrame);
                            restoreAnimationFrame = null;
                        }
                        
                        // Clean up event listeners
                        if (canvas) {
                            canvas.removeEventListener('mousemove', mouseMoveHandler);
                            canvas.removeEventListener('mouseup', mouseUpHandler);
                        }
                        // Also remove from document to catch mouseup outside canvas
                        document.removeEventListener('mouseup', mouseUpHandler);
                        mouseMoveHandler = null;
                        mouseUpHandler = null;
                        
                        // If it was a click (no movement), restore position
                        if (mouseDownNode && mouseDownNodePosition && !hasMoved) {
                            this.network.moveNode(mouseDownNode, mouseDownNodePosition.x, mouseDownNodePosition.y);
                        }
                        
                        // Re-enable dragging if it was disabled (shouldn't be needed, but safety net)
                        if (!dragNodesEnabled) {
                            this.network.setOptions({ interaction: { dragNodes: true, dragView: true } });
                            dragNodesEnabled = true;
                        }
                        
                        // Reset tracking
                        mouseDownNode = null;
                        mouseDownNodePosition = null;
                        mouseDownScreenPosition = null;
                        hasMoved = false;
                    };
                    
                    canvas.addEventListener('mousemove', mouseMoveHandler);
                    canvas.addEventListener('mouseup', mouseUpHandler);
                    // Also listen on document to catch mouseup outside canvas
                    document.addEventListener('mouseup', mouseUpHandler);
                }
            };
            container.addEventListener('mousedown', mouseDownHandler, { capture: true });
        }

        // Handle dragStart: if no movement detected, disable dragging and restore position
        this.network.on('dragStart', (params) => {
            if (params.nodes && params.nodes.length > 0 && mouseDownNode && mouseDownNodePosition && !hasMoved) {
                // Disable dragging and view dragging to prevent movement
                this.network.setOptions({ interaction: { dragNodes: false, dragView: false } });
                dragNodesEnabled = false;
                // Restore position in case vis-network already moved it slightly
                this.network.moveNode(mouseDownNode, mouseDownNodePosition.x, mouseDownNodePosition.y);
                
                // Start continuous position restoration until movement is detected
                const restorePosition = () => {
                    if (mouseDownNode && mouseDownNodePosition && !hasMoved) {
                        this.network.moveNode(mouseDownNode, mouseDownNodePosition.x, mouseDownNodePosition.y);
                        restoreAnimationFrame = requestAnimationFrame(restorePosition);
                    } else {
                        restoreAnimationFrame = null;
                    }
                };
                if (!restoreAnimationFrame) {
                    restoreAnimationFrame = requestAnimationFrame(restorePosition);
                }
            }
        });


        this.network.on('click', (params) => {
            // Prioritize nodes over edges - if a node is clicked, show node details even if edges are also detected
            if (params.nodes.length > 0) {
                // Node clicked - show node details
                const nodeId = params.nodes[0];
                // Look up node by id property (not array index)
                const node = this.nodes.find(n => n.id === nodeId);
                if (node && node.sgId) {
                    this.showNodeDetails(node);
                } else {
                    this.hideNodeDetails();
                }
            } else if (params.edges.length > 0) {
                const edgeId = params.edges[0];
                const edge = this.edges.find(e => e.id === edgeId);
                if (edge) {
                    const toNode = this.nodes.find(n => n.id === edge.to);
                    const fromNode = this.nodes.find(n => n.id === edge.from);
                    if (toNode && toNode.sgId) {
                        // Show target node with inbound rules filtered by source
                        this.showNodeDetails(toNode, fromNode);
                    }
                }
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

        const panel = document.getElementById('node-details-panel');
        const titleElement = document.getElementById('node-details-title');
        const content = document.getElementById('node-details-content');
        const tabsContainer = document.getElementById('node-details-tabs');
        
        if (!panel || !content || !titleElement || !tabsContainer) return;

        // Update title
        titleElement.textContent = 'Edge Details';

        // Hide tabs for edge details
        tabsContainer.innerHTML = '';

        // Update content with edge details
        content.innerHTML = `
            <div class="node-details-tab-content active">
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
            </div>
        `;

        panel.classList.add('visible');
    }

    hideEdgeDetails() {
        const panel = document.getElementById('node-details-panel');
        if (panel) {
            panel.classList.remove('visible');
        }
    }

    showNodeDetails(node, filterBySource = null) {
        const panel = document.getElementById('node-details-panel');
        const content = document.getElementById('node-details-content');
        const tabsContainer = document.getElementById('node-details-tabs');
        const titleElement = document.getElementById('node-details-title');
        if (!panel || !content || !tabsContainer || !titleElement) return;

        const sg = node.sgData;
        const currentData = this.getCurrentData();
        
        // Update title
        const nodeTitle = sg.GroupName || sg.GroupId || 'Security Group';
        titleElement.textContent = nodeTitle;

        // Determine which tab should be active
        const activeTab = filterBySource ? 'inbound-rules' : 'details';

        // Create tabs
        tabsContainer.innerHTML = `
            <button class="node-details-tab ${activeTab === 'details' ? 'active' : ''}" data-tab="details">Details</button>
            <button class="node-details-tab ${activeTab === 'network-interfaces' ? 'active' : ''}" data-tab="network-interfaces">Network Interfaces</button>
            <button class="node-details-tab ${activeTab === 'inbound-rules' ? 'active' : ''}" data-tab="inbound-rules">Inbound Rules</button>
        `;

        // Details tab content
        let detailsHtml = `<div class="node-details-tab-content ${activeTab === 'details' ? 'active' : ''}" id="tab-details">
            <div class="detail-section">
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
            </div>
        </div>`;

        // Network Interfaces tab content
        let networkInterfacesHtml = `<div class="node-details-tab-content ${activeTab === 'network-interfaces' ? 'active' : ''}" id="tab-network-interfaces">`;
        if (currentData.networkInterfaces) {
            const enis = this.findAllEnisForSecurityGroup(sg.GroupId, currentData);
            if (enis.length > 0) {
                networkInterfacesHtml += `<ul class="eni-list">`;
                enis.forEach(eni => {
                    networkInterfacesHtml += `<li class="eni-item">`;
                    networkInterfacesHtml += `<div class="eni-id">${eni.NetworkInterfaceId || 'N/A'}</div>`;
                    
                    if (eni.PrivateIpAddress) {
                        networkInterfacesHtml += `<div class="eni-detail">IP: ${eni.PrivateIpAddress}</div>`;
                    }
                    
                    if (eni.Attachment && eni.Attachment.InstanceId) {
                        const instance = this.findInstance(eni.Attachment.InstanceId, currentData);
                        if (instance) {
                            let instanceInfo = `Instance: ${eni.Attachment.InstanceId}`;
                            if (instance.Tags) {
                                const nameTag = instance.Tags.find(t => t.Key === 'Name');
                                if (nameTag) {
                                    instanceInfo = `Instance: ${nameTag.Value} (${eni.Attachment.InstanceId})`;
                                }
                            }
                            // Add power state if available
                            if (instance.State && instance.State.Name) {
                                const stateName = instance.State.Name;
                                const stateColor = stateName === 'running' ? '#1d8102' : (stateName === 'stopped' ? '#d13212' : '#545b64');
                                instanceInfo += ` <span style="color: ${stateColor}; font-weight: 500;">(${stateName})</span>`;
                            }
                            networkInterfacesHtml += `<div class="eni-detail">${instanceInfo}</div>`;
                        } else {
                            networkInterfacesHtml += `<div class="eni-detail">Instance: ${eni.Attachment.InstanceId}</div>`;
                        }
                    }
                    
                    if (eni.Description) {
                        networkInterfacesHtml += `<div class="eni-detail">Description: ${eni.Description}</div>`;
                    }
                    
                    networkInterfacesHtml += `</li>`;
                });
                networkInterfacesHtml += `</ul>`;
            } else {
                networkInterfacesHtml += `<div class="detail-item">No network interfaces found for this security group</div>`;
            }
        } else {
            networkInterfacesHtml += `<div class="detail-item">Network interfaces data not loaded</div>`;
        }
        networkInterfacesHtml += `</div>`;

        // Inbound Rules tab content
        let inboundRulesHtml = `<div class="node-details-tab-content ${activeTab === 'inbound-rules' ? 'active' : ''}" id="tab-inbound-rules">`;
        
        if (sg.IpPermissions && sg.IpPermissions.length > 0) {
            // Extract all unique sources for the filter dropdown
            const allSources = new Set();
            const sourceMap = new Map(); // Map source string to source identifier
            
            sg.IpPermissions.forEach((permission) => {
                if (permission.UserIdGroupPairs && permission.UserIdGroupPairs.length > 0) {
                    permission.UserIdGroupPairs.forEach(pair => {
                        const sgId = pair.GroupId || pair.GroupName || 'N/A';
                        const sourceStr = `Security Group: ${sgId}`;
                        allSources.add(sourceStr);
                        sourceMap.set(sourceStr, { type: 'sg', id: sgId });
                    });
                }
                if (permission.IpRanges && permission.IpRanges.length > 0) {
                    permission.IpRanges.forEach(range => {
                        const cidr = range.CidrIp || '0.0.0.0/0';
                        const desc = range.Description ? ` (${range.Description})` : '';
                        const sourceStr = `CIDR: ${cidr}${desc}`;
                        allSources.add(sourceStr);
                        sourceMap.set(sourceStr, { type: 'cidr', id: cidr });
                    });
                }
                if (permission.PrefixListIds && permission.PrefixListIds.length > 0) {
                    permission.PrefixListIds.forEach(pl => {
                        const plId = pl.PrefixListId || 'N/A';
                        const sourceStr = `Prefix List: ${plId}`;
                        allSources.add(sourceStr);
                        sourceMap.set(sourceStr, { type: 'prefixList', id: plId });
                    });
                }
            });
            
            // Determine default filter value
            let defaultFilter = 'all';
            if (filterBySource) {
                // Identify source type from node properties
                if (filterBySource.sgId) {
                    // Security group node
                    const matchingSource = Array.from(allSources).find(s => 
                        s.includes(`Security Group: ${filterBySource.sgId}`) || 
                        s.includes(filterBySource.sgId)
                    );
                    if (matchingSource) {
                        defaultFilter = matchingSource;
                    }
                } else if (filterBySource.cidr) {
                    // CIDR node
                    const matchingSource = Array.from(allSources).find(s => {
                        const cidrStr = `CIDR: ${filterBySource.cidr}`;
                        return s === cidrStr || s.startsWith(cidrStr);
                    });
                    if (matchingSource) {
                        defaultFilter = matchingSource;
                    }
                } else if (filterBySource.prefixListId) {
                    // Prefix list node
                    const matchingSource = Array.from(allSources).find(s => 
                        s.includes(`Prefix List: ${filterBySource.prefixListId}`) || 
                        s.includes(filterBySource.prefixListId)
                    );
                    if (matchingSource) {
                        defaultFilter = matchingSource;
                    }
                }
            }
            
            // Add filter dropdown
            inboundRulesHtml += `
                <div style="margin-bottom: 16px; display: flex; align-items: center; gap: 12px;">
                    <label for="inbound-rules-filter" style="font-weight: 500; color: #16191f; white-space: nowrap;">Filter by Source:</label>
                    <select id="inbound-rules-filter" style="flex: 1; padding: 8px; border: 1px solid #d5dbdb; border-radius: 4px; font-size: 14px; background: #ffffff;">
                        <option value="all" ${defaultFilter === 'all' ? 'selected' : ''}>All Sources</option>
                        ${Array.from(allSources).sort().map(source => 
                            `<option value="${source.replace(/"/g, '&quot;')}" ${defaultFilter === source ? 'selected' : ''}>${source}</option>`
                        ).join('')}
                    </select>
                </div>
            `;
            
            inboundRulesHtml += `<ul class="eni-list" id="inbound-rules-list">`;
            
            // Store permissions data for filtering
            const permissionsData = [];
            sg.IpPermissions.forEach((permission, index) => {
                const protocol = permission.IpProtocol === '-1' ? 'All' : (permission.IpProtocol || 'All');
                const fromPort = permission.FromPort !== undefined ? permission.FromPort : 'Any';
                const toPort = permission.ToPort !== undefined ? permission.ToPort : 'Any';
                const portRange = fromPort === toPort ? String(fromPort) : `${fromPort}-${toPort}`;
                
                // Extract sources for this rule
                const ruleSources = [];
                if (permission.UserIdGroupPairs && permission.UserIdGroupPairs.length > 0) {
                    permission.UserIdGroupPairs.forEach(pair => {
                        ruleSources.push(`Security Group: ${pair.GroupId || pair.GroupName || 'N/A'}`);
                    });
                }
                if (permission.IpRanges && permission.IpRanges.length > 0) {
                    permission.IpRanges.forEach(range => {
                        const cidr = range.CidrIp || '0.0.0.0/0';
                        const desc = range.Description ? ` (${range.Description})` : '';
                        ruleSources.push(`CIDR: ${cidr}${desc}`);
                    });
                }
                if (permission.PrefixListIds && permission.PrefixListIds.length > 0) {
                    permission.PrefixListIds.forEach(pl => {
                        ruleSources.push(`Prefix List: ${pl.PrefixListId || 'N/A'}`);
                    });
                }
                
                permissionsData.push({
                    index,
                    protocol,
                    portRange,
                    sources: ruleSources,
                    permission
                });
            });
            
            // Render all rules (filtering will be done via CSS display)
            permissionsData.forEach(({ index, protocol, portRange, sources }) => {
                const shouldShow = defaultFilter === 'all' || sources.some(s => s === defaultFilter);
                const displayStyle = shouldShow ? '' : 'style="display: none;"';
                
                inboundRulesHtml += `<li class="eni-item" ${displayStyle}>`;
                inboundRulesHtml += `<div class="eni-id">Rule ${index + 1}</div>`;
                inboundRulesHtml += `<div class="eni-detail">Protocol: ${protocol}</div>`;
                inboundRulesHtml += `<div class="eni-detail">Port Range: ${portRange}</div>`;
                
                if (sources.length > 0) {
                    inboundRulesHtml += `<div class="eni-detail">Sources:</div>`;
                    sources.forEach(source => {
                        inboundRulesHtml += `<div class="eni-detail" style="margin-left: 16px;">• ${source}</div>`;
                    });
                } else {
                    inboundRulesHtml += `<div class="eni-detail">No sources specified</div>`;
                }
                
                inboundRulesHtml += `</li>`;
            });
            
            inboundRulesHtml += `</ul>`;
        } else {
            inboundRulesHtml += `<div class="detail-item">No inbound rules configured</div>`;
        }
        inboundRulesHtml += `</div>`;

        content.innerHTML = detailsHtml + networkInterfacesHtml + inboundRulesHtml;
        panel.classList.add('visible');
        
        // Add class to visualization container to adjust network height
        const visualization = document.querySelector('.visualization');
        if (visualization) {
            visualization.classList.add('node-details-visible');
        }

        // Setup tab switching
        const tabs = tabsContainer.querySelectorAll('.node-details-tab');
        tabs.forEach(tab => {
            tab.addEventListener('click', () => {
                const tabName = tab.getAttribute('data-tab');
                
                // Update active tab
                tabs.forEach(t => t.classList.remove('active'));
                tab.classList.add('active');
                
                // Update active content
                const allTabContents = content.querySelectorAll('.node-details-tab-content');
                allTabContents.forEach(tc => tc.classList.remove('active'));
                const activeContent = content.querySelector(`#tab-${tabName}`);
                if (activeContent) {
                    activeContent.classList.add('active');
                }
            });
        });

        // Setup inbound rules filter (if inbound rules exist)
        if (sg.IpPermissions && sg.IpPermissions.length > 0) {
            const filterSelect = document.getElementById('inbound-rules-filter');
            const rulesList = document.getElementById('inbound-rules-list');
            
            if (filterSelect && rulesList) {
                filterSelect.addEventListener('change', function() {
                    const selectedSource = this.value;
                    const allRules = rulesList.querySelectorAll('.eni-item');
                    
                    allRules.forEach((rule) => {
                        // Get the rule index from the rule content
                        const ruleIdElement = rule.querySelector('.eni-id');
                        if (!ruleIdElement) return;
                        
                        const ruleMatch = ruleIdElement.textContent.match(/Rule (\d+)/);
                        if (!ruleMatch) return;
                        
                        const ruleIndex = parseInt(ruleMatch[1]) - 1;
                        const permission = sg.IpPermissions[ruleIndex];
                        if (!permission) return;
                        
                        // Extract sources for this rule
                        const ruleSources = [];
                        if (permission.UserIdGroupPairs && permission.UserIdGroupPairs.length > 0) {
                            permission.UserIdGroupPairs.forEach(pair => {
                                ruleSources.push(`Security Group: ${pair.GroupId || pair.GroupName || 'N/A'}`);
                            });
                        }
                        if (permission.IpRanges && permission.IpRanges.length > 0) {
                            permission.IpRanges.forEach(range => {
                                const cidr = range.CidrIp || '0.0.0.0/0';
                                const desc = range.Description ? ` (${range.Description})` : '';
                                ruleSources.push(`CIDR: ${cidr}${desc}`);
                            });
                        }
                        if (permission.PrefixListIds && permission.PrefixListIds.length > 0) {
                            permission.PrefixListIds.forEach(pl => {
                                ruleSources.push(`Prefix List: ${pl.PrefixListId || 'N/A'}`);
                            });
                        }
                        
                        const shouldShow = selectedSource === 'all' || 
                            ruleSources.some(s => s === selectedSource);
                        
                        rule.style.display = shouldShow ? '' : 'none';
                    });
                });
            }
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


