package Mojo::OIDC::Tokens;

use 5.020;
use warnings;
use experimental qw/signatures postderef lexical_subs/;

use parent 'Mojo::OAuth2::Tokens';

sub validate_id_token($self, $ticket) {
	return $self->{client}->validate_id_token($self->id_token, $ticket);
}

1;

# ABSTRACT: An OIDC token response

=head1 SYNOPSIS

 my ($url, $ticket) = $client->create_authorization_request(%args);
 ... # Redirect and receive a response
 my $authorization = $client->accept_authorization_response($response, $ticket);
 my $tokens = $authorization->get_tokens;
 my $id_claims = $tokens->validate_id_token($ticket);

=head1 DESCRIPTION

This represents an OAuth2 token response, containing some subset of an access token, an ID token, and refresh token. It inherits most of its methods from C<Mojo::OAuth2::Tokens>, but adds one more of its own.

=method validate_id_token

 my $id_claims = $tokens->validate_id_token($ticket);

This will validate the ID token in the token response, and returns the set of claims if successful.
