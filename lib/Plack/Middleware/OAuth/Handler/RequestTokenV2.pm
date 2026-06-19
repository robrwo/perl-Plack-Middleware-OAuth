package Plack::Middleware::OAuth::Handler::RequestTokenV2;
use warnings;
use strict;
use parent qw(Plack::Middleware::OAuth::Handler);
use Crypt::SysRandom qw(random_bytes);
use Plack::Session;

sub default_callback {
    my $self = shift;
    my $provider = $self->provider;
    my $env = $self->env;
    # 'REQUEST_URI' => '/oauth/twitter',
    # 'SCRIPT_NAME' => '/oauth',
    # 'PATH_INFO' => '/twitter',
    return URI->new( $env->{'psgi.url_scheme'} . '://' .
        $env->{HTTP_HOST} . $env->{SCRIPT_NAME} . '/' . lc($provider) . '/callback' );
}

sub run {
    my $self = shift;
    my $config = $self->config;
    my $provider = $self->provider;
    my $env = $self->env;

    # CSRF defense (RFC 6749 §10.12): generate a CSPRNG-backed state
    # token, store it in the session keyed by provider name, send it
    # to the upstream so the callback can verify the response was
    # initiated by THIS browser session.
    my $state = unpack("H*", random_bytes(16));
    my $session = Plack::Session->new($env);
    $session->set("oauth.${provider}.state", $state);

	# "https://www.facebook.com/dialog/oauth?client_id=YOUR_APP_ID&redirect_uri=YOUR_URL";
	my $uri = URI->new( $config->{authorize_url} );
    my %query = (
		client_id     => $config->{client_id},
		redirect_uri  => $config->{redirect_uri}  || $self->default_callback,
		response_type => $config->{response_type} || 'code',
		scope         => $config->{scope},
		state         => $state,
    );
	$uri->query_form( %query );
	return $self->redirect( $uri );
}

1;
