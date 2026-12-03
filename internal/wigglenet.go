package internal

import (
	"context"
	"net/netip"

	"github.com/tibordp/wigglenet/internal/cni"
	"github.com/tibordp/wigglenet/internal/config"
	"github.com/tibordp/wigglenet/internal/controller"
	"github.com/tibordp/wigglenet/internal/firewall"
	"github.com/tibordp/wigglenet/internal/metrics"
	"github.com/tibordp/wigglenet/internal/networkpolicy"
	"github.com/tibordp/wigglenet/internal/wireguard"

	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/klog/v2"
)

// Version is the build version reported via the wigglenet_build_info metric.
// It is overridden at build time with -ldflags "-X github.com/tibordp/wigglenet/internal.Version=<version>".
var Version = "dev"

type Wigglenet interface {
	Run(ctx context.Context)
}

func New(ctx context.Context) (Wigglenet, error) {
	kubeconfig, err := rest.InClusterConfig()
	if err != nil {
		return nil, err
	}

	clientset, err := kubernetes.NewForConfig(kubeconfig)
	if err != nil {
		return nil, err
	}

	// Create separate channels for firewall manager
	podCIDRUpdates := make(chan []netip.Prefix)
	policyUpdates := make(chan []firewall.NetworkPolicyRule)
	firewallManager, err := firewall.New(podCIDRUpdates, policyUpdates)
	if err != nil {
		return nil, err
	}

	var ctrl controller.Controller
	var publicKey []byte

	if config.FirewallOnly || config.NativeRouting {
		// No Wireguard manager runs to reconcile symmetric routing, so remove
		// what an earlier configuration may have left behind
		if err := wireguard.RemoveSymmetricRouting(klog.FromContext(ctx)); err != nil {
			klog.FromContext(ctx).Error(err, "failed to remove symmetric routing rules")
		}
	}

	if config.FirewallOnly {
		ctrl, err = controller.NewController(clientset, nil, nil, podCIDRUpdates)
		if err != nil {
			return nil, err
		}
	} else if config.NativeRouting {
		cniwriter := cni.NewCNIConfigWriter()
		ctrl, err = controller.NewController(clientset, nil, cniwriter, podCIDRUpdates)
		if err != nil {
			return nil, err
		}
	} else {
		wg, err := wireguard.NewManager(ctx)
		if err != nil {
			return nil, err
		}

		cniwriter := cni.NewCNIConfigWriter()
		ctrl, err = controller.NewController(clientset, wg, cniwriter, podCIDRUpdates)
		if err != nil {
			return nil, err
		}
		publicKey = wg.PublicKey()

		if config.EnableMetrics {
			metrics.RegisterWireGuardCollector(wg)
		}
	}

	// Create NetworkPolicy controller if enabled
	var netpolController networkpolicy.Controller
	if config.EnableNetworkPolicy {
		netpolController, err = networkpolicy.NewController(clientset, policyUpdates)
		if err != nil {
			return nil, err
		}
	}

	if config.EnableMetrics {
		metrics.SetBuildInfo(Version, string(config.FirewallBackendMode))
	}

	// Populate the node annotations
	if err = controller.SetupNode(ctx, clientset.CoreV1().Nodes(), publicKey); err != nil {
		return nil, err
	}

	return &wigglenet{
		controller:       ctrl,
		firewallManager:  firewallManager,
		netpolController: netpolController,
	}, nil
}

type wigglenet struct {
	controller       controller.Controller
	firewallManager  firewall.Manager
	netpolController networkpolicy.Controller
}

func (c *wigglenet) Run(ctx context.Context) {
	wg := wait.Group{}

	wg.StartWithContext(ctx, c.firewallManager.Run)
	wg.StartWithContext(ctx, c.controller.Run)

	// Start NetworkPolicy controller if enabled
	if c.netpolController != nil {
		wg.StartWithContext(ctx, c.netpolController.Run)
	}

	// Start metrics server if enabled
	if config.EnableMetrics {
		var tlsCfg *metrics.TLSConfig
		if config.MetricsTLSCertFile != "" {
			tlsCfg = &metrics.TLSConfig{
				CertFile:     config.MetricsTLSCertFile,
				KeyFile:      config.MetricsTLSKeyFile,
				ClientCAFile: config.MetricsTLSClientCA,
			}
		}
		wg.StartWithContext(ctx, func(ctx context.Context) {
			metrics.Run(ctx, config.MetricsBindAddr, tlsCfg)
		})
	}

	wg.Wait()
}
