package Mojo::OIDC::Tokens;

use 5.020;
use warnings;
use experimental qw/signatures postderef lexical_subs/;

use parent 'Mojo::OAuth2::Tokens';

sub validate_id_token($self, $ticket) {
	return $self->{client}->validate_id_token($self->id_token, $ticket);
}

1;
